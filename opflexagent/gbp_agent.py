#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

import importlib
import signal
import sys
import time

# We need to ensure that the monkey-patch gets applied
# before other packages that use eventlet get imported
import eventlet
eventlet.monkey_patch()

from neutron.agent.common import ip_lib
from neutron.agent.common import polling
from neutron.agent import rpc as agent_rpc
from neutron.agent import securitygroups_rpc as agent_sg_rpc
from neutron.api.rpc.handlers import securitygroups_rpc as sg_rpc
from neutron.common import config as common_config
from neutron.common import utils as q_utils
from neutron.conf.agent import common as config
from neutron.conf.agent import dhcp as dhcp_config
from neutron.plugins.ml2.drivers.openvswitch.agent import (
    ovs_neutron_agent as ovs)
from neutron_lib.agent import topics
from neutron_lib import constants as n_constants
from neutron_lib import context
from neutron_lib import exceptions
from neutron_lib.plugins.ml2 import ovs_constants as constants
from opflexagent._i18n import _
from opflexagent import as_metadata_manager
from opflexagent import constants as ofcst
from opflexagent import opflex_notify
from opflexagent import rpc
from opflexagent.utils.ep_managers import endpoint_file_manager as ep_manager
from opflexagent.utils.port_managers import async_port_manager as port_manager
from opflexagent.utils import utils
from oslo_config import cfg
from oslo_log import log as logging
from oslo_service import loopingcall
from oslo_utils import excutils

LOG = logging.getLogger(__name__)

DVS_AGENT_MODULE = 'vmware_dvs.agent.dvs_neutron_agent'


# TODO(bose) Remove when we switch to using RPC method
# get_devices_details_list_and_failed_devices
class DeviceListRetrievalError(exceptions.NeutronException):
    message = _("Unable to retrieve port details for devices: %(devices)s ")


class GBPOpflexAgent(sg_rpc.SecurityGroupAgentRpcCallbackMixin,
                     rpc.OpenstackRpcMixin):
    """Group Based Policy Opflex Agent.

    The GBP opflex agent assumes a pre-existing bridge (integration bridge is
    not required). This agent is an interface between Openstack Neutron and
    agent-ovs, which renders policies from an OpFlex-based SDN controller
    (like Cisco ACI) into OpenFlow rules for OVS.

    The GBP Opflex Agent
    """

    def __init__(self, root_helper=None, *args, **kwargs):
        self.opflex_networks = kwargs['opflex_networks']
        if self.opflex_networks and self.opflex_networks[0] == '*':
            self.opflex_networks = None
        self.vlan_networks = kwargs['vlan_networks']
        if self.vlan_networks and self.vlan_networks[0] == '*':
            self.vlan_networks = None
        self.root_helper = root_helper
        self.notify_worker = opflex_notify.worker()
        self.host = cfg.CONF.host
        agent_conf = cfg.CONF.AGENT
        opflex_conf = cfg.CONF.OPFLEX

        self.agent_state = {
            'binary': 'neutron-opflex-agent',
            'host': self.host,
            'topic': n_constants.L2_AGENT_TOPIC,
            'configurations': {'opflex_networks': self.opflex_networks,
                               'vlan_networks': self.vlan_networks},
            'start_flag': True}

        # Initialize OVS Manager
        bridge_manager_class = utils.get_bridge_manager(
            opflex_conf)
        self.bridge_manager, self.agent_state = (
            bridge_manager_class.initialize(
                self.host, cfg.CONF, self.agent_state))

        # Stores port update notifications for processing in main rpc loop
        self.updated_ports = set()
        # Retain replacements across resyncs until DOWN/cleanup succeeds.
        self._pending_replacements = set()
        # Stores port delete notifications
        self.deleted_ports = set()
        # Stores VRF update notifications
        self.updated_vrf = set()
        # Stores SNAT update notifications
        self.updated_snat = set()
        # Stores the port IDs whose binding has been deactivated
        self.deactivated_bindings = set()
        # Stores the port IDs whose binding has been activated
        self.activated_bindings = set()
        self.setup_rpc()
        self.local_ip = self.bridge_manager.get_local_ip()
        self.polling_interval = agent_conf.polling_interval
        self.config_apply_interval = kwargs['config_apply_interval']
        self.minimize_polling = agent_conf.minimize_polling
        self.ovsdb_monitor_respawn_interval = (
            agent_conf.ovsdb_monitor_respawn_interval or
            constants.DEFAULT_OVSDBMON_RESPAWN)
        self.setup_report()
        self.supported_pt_network_types = [
            ofcst.TYPE_OPFLEX, n_constants.TYPE_VLAN
        ]

        # Initialize iteration counter
        self.iter_num = 0
        self.run_daemon_loop = True
        # The initialization is complete; we can start receiving messages
        self.connection.consume_in_threads()

        self.quitting_rpc_timeout = agent_conf.quitting_rpc_timeout
        # Initialize the Endpoint Manager.
        # TODO(ivar): make these components pluggable.
        self.ep_manager = ep_manager.EndpointFileManager().initialize(
            self.host, self.bridge_manager, kwargs)
        self.port_manager = port_manager.AsyncPortManager().initialize(
            self.host, self, kwargs)

    def setup_report(self):
        report_interval = cfg.CONF.AGENT.report_interval
        # Be synchronous for the first report
        self.use_call = True
        if report_interval:
            heartbeat = loopingcall.FixedIntervalLoopingCall(
                self._report_state)
            heartbeat.start(interval=report_interval)

    def _report_state(self):
        # How many devices are likely used by a VM
        self.agent_state.get('configurations')['devices'] = (
            self.bridge_manager.int_br_device_count)
        ep_mgr = getattr(self, 'ep_manager', None)
        if ep_mgr and hasattr(ep_mgr, 'get_dist_snat_mappings'):
            self.agent_state.get('configurations')['dist_snat_mappings'] = (
                ep_mgr.get_dist_snat_mappings())
        else:
            self.agent_state.get('configurations')['dist_snat_mappings'] = {}

        try:
            self.state_rpc.report_state(self.context,
                                        self.agent_state,
                                        self.use_call)
            self.use_call = False
            self.agent_state.pop('start_flag', None)
        except Exception:
            LOG.exception("Failed reporting state!")

    def binding_deactivate(self, context, **kwargs):
        if kwargs.get('host') != self.host:
            return
        port_id = kwargs.get('port_id')
        self.deactivated_bindings.add(port_id)

    def binding_activate(self, context, **kwargs):
        if kwargs.get('host') != self.host:
            return
        port_id = kwargs.get('port_id')
        self.activated_bindings.add(port_id)

    def process_deactivated_bindings(self, port_info):
        # don't try to deactivate bindings for removed ports since they are
        # already gone
        if 'removed' in port_info:
            self.deactivated_bindings -= port_info['removed']
        while self.deactivated_bindings:
            self.deactivated_bindings.pop()

    def process_activated_bindings(self, port_info, activated_bindings_copy):
        # Compute which ports for activated bindings are still present...
        activated_bindings_copy &= port_info['current']
        # ...and treat them as just added
        if port_info.get('added'):
            port_info['added'] |= activated_bindings_copy
        else:
            port_info['added'] = activated_bindings_copy

    def setup_rpc(self):
        self.agent_id = 'opflex-agent-%s' % cfg.CONF.host
        self.context = context.get_admin_context_without_session()
        # Set GBP rpc API
        self.of_rpc = rpc.GBPServerRpcApi(rpc.TOPIC_OPFLEX)
        self.plugin_rpc = ovs.OVSPluginApi(topics.PLUGIN)
        self.plugin_rpc.register_legacy_notification_callbacks(self)
        self.sg_plugin_rpc = sg_rpc.SecurityGroupServerRpcApi(topics.PLUGIN)
        self.sg_agent = agent_sg_rpc.SecurityGroupAgentRpc(
            self.context, self.sg_plugin_rpc, defer_refresh_firewall=True)

        self.state_rpc = agent_rpc.PluginReportStateAPI(topics.PLUGIN)
        self.topic = topics.AGENT
        self.endpoints = [self]
        consumers = [[topics.PORT, topics.UPDATE],
                     [topics.PORT, topics.DELETE],
                     [topics.SECURITY_GROUP, topics.UPDATE],
                     [topics.SUBNET, topics.UPDATE],
                     [rpc.TOPIC_OPFLEX, rpc.NOTIFY_SNAT, topics.UPDATE],
                     [rpc.TOPIC_OPFLEX, rpc.VRF, topics.UPDATE],
                     [rpc.TOPIC_OPFLEX, rpc.SNAT, topics.UPDATE]]

        self.connection = agent_rpc.create_consumers(
            self.endpoints, self.topic, consumers, start_listening=False)

    def _agent_has_updates(self, polling_manager):
        return (polling_manager.is_polling_required or
                self.updated_ports or
                self._pending_replacements or
                self.deleted_ports or
                self.updated_vrf or
                self.updated_snat or
                self.deactivated_bindings or
                self.activated_bindings or
                self.sg_agent.firewall_refresh_needed())

    def _info_has_changes(self, port_info):
        return (port_info.get('added') or
                port_info.get('removed') or
                port_info.get('updated') or
                port_info.get('replaced') or
                self._pending_replacements or
                port_info.get('vrf_updated') or
                port_info.get('snat_updated'))

    def try_port_binding(self, port, net_uuid, network_type, physical_network,
                         fixed_ips, device_owner, segmentation_id):
        port.net_uuid = net_uuid
        port.device_owner = device_owner
        port.fixed_ips = fixed_ips
        port.segmentation_id = segmentation_id
        port.network_type = network_type
        if not port.gbp_details:
            # Mapping is empty, this port left the Opflex policy space.
            LOG.warning("Mapping for port %s is None, undeclaring the"
                        "Endpoint", port.vif_id)
            self.port_unbound(port.vif_id)
        elif network_type == ofcst.TYPE_OPFLEX:
            if ((self.opflex_networks is None) or
                    (physical_network in self.opflex_networks)):
                # Endpoint Manager to process the EP info
                LOG.debug("Processing the endpoint mapping "
                          "for port %(port)s: \n mapping: %(mapping)s",
                          {'port': port.vif_id,
                           'mapping': port.gbp_details})
                self.port_bound(port)
            else:
                LOG.error("Cannot provision OPFLEX network for "
                          "net-id=%(net_uuid)s - no bridge for "
                          "physical_network %(physical_network)s",
                          {'net_uuid': net_uuid,
                           'physical_network': physical_network})
        elif network_type == n_constants.TYPE_VLAN:
            if ((self.vlan_networks is None) or
                    (physical_network in self.vlan_networks)):
                # Endpoint Manager to process the EP info
                LOG.debug("Processing the endpoint mapping "
                          "for port %(port)s: \n mapping: %(mapping)s",
                          {'port': port.vif_id,
                           'mapping': port.gbp_details})
                self.port_bound(port)
            else:
                LOG.error("Cannot provision VLAN network for "
                          "net-id=%(net_uuid)s - no bridge for "
                          "physical_network %(physical_network)s",
                          {'net_uuid': net_uuid,
                           'physical_network': physical_network})
        else:
            LOG.error("Network type %(net_type)s not supported for "
                      "Policy Target provisioning. Supported types: "
                      "%(supported)s",
                      {'net_type': network_type,
                       'supported': self.supported_pt_network_types})

    def port_bound(self, port):
        self.bridge_manager.add_patch_ports([port.vif_id])
        self.ep_manager.declare_endpoint(port, port.gbp_details)
        self.bridge_manager.manage_trunk(port)

    def port_unbound(self, vif_id):
        """Unbind port."""
        self.ep_manager.undeclare_endpoint(vif_id)
        self.bridge_manager.delete_patch_ports([vif_id])
        self.bridge_manager.unmanage_trunk(vif_id)

    def process_network_ports(self, port_info, ovs_restarted):
        resync_a = False
        resync_b = False
        self._pending_replacements.update(port_info.get('replaced', ()))
        for device in sorted(self._pending_replacements):
            LOG.info("Processing VIF replacement for port %s: "
                     "reporting DOWN before reconfiguration", device)
            if self.treat_devices_removed({device}):
                LOG.error("VIF replacement cleanup failed for port %s; "
                          "deferring reconfiguration until retry", device)
                return True
            self._pending_replacements.discard(device)
            removed = port_info.get('removed', set())
            was_removed = device in removed
            removed.discard(device)
            if device in port_info['current'] and not was_removed:
                port_info.setdefault('added', set()).add(device)
            else:
                port_info.get('added', set()).discard(device)
                port_info.get('updated', set()).discard(device)
            LOG.info("VIF replacement cleanup completed for port %s", device)
        self.sg_agent.setup_port_filters(port_info.get('added', set()),
                                         port_info.get('updated', set()))
        # VIF wiring needs to be performed always for 'new' devices.
        # For updated ports, re-wiring is not needed in most cases, but needs
        # to be performed anyway when the admin state of a device is changed.
        # A device might be both in the 'added' and 'updated'
        # list at the same time; avoid processing it twice.
        devices_added_updated = (port_info.get('added', set()) |
                                 port_info.get('updated', set()))
        if devices_added_updated:
            start = time.time()
            try:
                # Schedule request for port update
                self.port_manager.schedule_update(devices_added_updated)
                # Apply configuration
                skipped_devices = self.port_manager.apply_config()
                LOG.debug("process_network_ports - iteration:%(iter_num)d - "
                          "treat_devices_added_or_updated completed. "
                          "Skipped %(num_skipped)d devices of "
                          "%(num_current)d devices currently available. "
                          "Time elapsed: %(elapsed).3f",
                          {'iter_num': self.iter_num,
                           'num_skipped': len(skipped_devices),
                           'num_current': len(port_info['current']),
                           'elapsed': time.time() - start})
                # Update the list of current ports storing only those which
                # have been actually processed.
                port_info['current'] = (port_info['current'] -
                                        set(skipped_devices))
            except DeviceListRetrievalError:
                # Need to resync as there was an error with server
                # communication.
                LOG.exception("process_network_ports - iteration:%d - "
                              "failure while retrieving port details "
                              "from server", self.iter_num)
                resync_a = True
        if 'removed' in port_info:
            start = time.time()
            resync_b = self.treat_devices_removed(port_info['removed'])
            LOG.debug("process_network_ports - iteration:%(iter_num)d - "
                      "treat_devices_removed completed in %(elapsed).3f",
                      {'iter_num': self.iter_num,
                       'elapsed': time.time() - start})
        stale_eps = [ep for ep in self.ep_manager.get_stale_endpoints()]
        if stale_eps:
            self.treat_devices_removed(stale_eps)
        if port_info.get('vrf_updated'):
            self.process_vrf_update(port_info['vrf_updated'])
        if port_info.get('snat_updated'):
            self.process_snat_update(port_info['snat_updated'])
        # If one of the above operations fails => resync with plugin
        return resync_a | resync_b

    def treat_devices_removed(self, devices):
        resync = False
        self.port_manager.unschedule_update(devices)
        self.sg_agent.remove_devices_filter(devices)
        for device in devices:
            LOG.info("Attachment %s removed", device)
            try:
                self.plugin_rpc.update_device_down(self.context,
                                                   device,
                                                   self.agent_id,
                                                   cfg.CONF.host)
            except Exception as e:
                LOG.debug("port_removed failed for %(device)s: %(e)s",
                          {'device': device, 'e': e})
                resync = True
                continue
            self.port_unbound(device)
        return resync

    def process_vrf_update(self, vrf_update):
        # TODO(ivar): use the async model
        vrf_details_list = self.of_rpc.get_vrf_details_list(
            self.context, self.agent_id, vrf_update, self.host)
        for details in vrf_details_list:
            # REVISIT(ivar): this is not a public facing API, we will move to
            # the right method once the redesign is complete.
            self.ep_manager.vrf_info_to_file(details)

    def process_snat_update(self, snat_update):
        # TODO(thbachma): use the async model
        requested_snats = set(snat_update or [])
        seen_snats = set()
        snat_details_list = self.of_rpc.get_snat_details_list(
            self.context, agent_id=self.agent_id,
            snat_ids=requested_snats, host=self.host)
        for details in (snat_details_list or []):
            # REVISIT(thbachma): this is not a public facing API, we will
            # move to the right method once the redesign is complete.
            keep = True
            snat_uuid = details and details.get("snat_uuid")
            # responses should always have the host SNAT key and UUID
            if not snat_uuid:
                LOG.error("Received SNAT update with no SNAT data")
                continue
            seen_snats.add(snat_uuid)
            # If we don't have all the data, then this is a deletion.
            if not details.get("service_mac"):
                keep = False
            hsi = details
            # TODO(thbachma): For now, mapping can be an empty dict,
            # but it should at least include the vrf_name and vrf_tenant.
            mapping = {}
            self.ep_manager.dist_snat_manager.sync_host_snat_ip(
                hsi, mapping, keep=keep)
        for snat_uuid in (requested_snats - seen_snats):
            self.ep_manager.dist_snat_manager.sync_host_snat_ip(
                {'snat_uuid': snat_uuid}, {}, keep=False)

    def treat_devices_added_or_updated(self, details):
        """Process added or updated devices
        :param: Port details retrieved from the Neutron server
        :returns: Boolean indicating whether the device was processed or
                  skipped
        """
        device = details['device']
        LOG.debug("Processing port: %s", device)
        # REVISIT(ivar): this is not a public facing API, we will move to
        # the right method once the redesign is complete.
        port = self.bridge_manager.get_vif_port_by_id(device)
        if port:
            gbp_details = details.get('gbp_details')
            trunk_details = details.get('trunk_details')
            neutron_details = details.get('neutron_details')
            if gbp_details and 'port_id' not in gbp_details:
                # The port is dead
                details.pop('port_id', None)
            if (gbp_details and gbp_details.get('host') and
                gbp_details['host'] != self.host):
                self.port_unbound(device)
                return False
            elif neutron_details and 'port_id' in neutron_details:
                LOG.info("Port %(device)s updated. Details: %(details)s",
                         {'device': device, 'details': details})
                # Inject GBP/Trunk details
                port.gbp_details = gbp_details
                port.trunk_details = trunk_details
                self.treat_vif_port(port, neutron_details['port_id'],
                                    neutron_details['network_id'],
                                    neutron_details['network_type'],
                                    neutron_details['physical_network'],
                                    neutron_details['admin_state_up'],
                                    neutron_details['fixed_ips'],
                                    neutron_details['device_owner'],
                                    neutron_details['segmentation_id'])
                # update plugin about port status
                if neutron_details.get('admin_state_up'):
                    LOG.debug("Setting status for %s to UP", device)
                    self.plugin_rpc.update_device_up(
                        self.context, device, self.agent_id, self.host)
                else:
                    LOG.debug("Setting status for %s to DOWN", device)
                    self.plugin_rpc.update_device_down(
                        self.context, device, self.agent_id, self.host)
                LOG.info("Configuration for device %s completed.",
                         device)
            else:
                LOG.warning("Device %s not defined on plugin", device)
                if port and port.ofport != -1:
                    self.port_unbound(port.vif_id)
                    return False
        else:
            # The port disappeared and cannot be processed
            LOG.info("Port %s was not found on the integration bridge "
                     "and will therefore not be processed", device)
            self.port_unbound(device)
            return False
        return True

    def treat_vif_port(self, vif_port, port_id, network_id, network_type,
                       physical_network, admin_state_up,
                       fixed_ips, device_owner, segmentation_id):
        # When this function is called for a port, the port should have
        # an OVS ofport configured, as only these ports were considered
        # for being treated. If that does not happen, it is a potential
        # error condition of which operators should be aware
        if not vif_port.ofport:
            LOG.warning("VIF port: %s has no ofport configured, "
                     "and might not be able to transmit", vif_port.vif_id)
        if vif_port:
            if admin_state_up:
                self.try_port_binding(vif_port, network_id, network_type,
                                      physical_network, fixed_ips,
                                      device_owner, segmentation_id)
            else:
                self.port_unbound(vif_port.vif_id)
        else:
            LOG.debug("No VIF port for port %s defined on agent.", port_id)

    def loop_count_and_wait(self, start_time, port_stats):
        # sleep till end of polling interval
        elapsed = time.time() - start_time
        LOG.debug("Agent rpc_loop - iteration:%(iter_num)d "
                  "completed. Processed ports statistics: "
                  "%(port_stats)s. Elapsed:%(elapsed).3f",
                  {'iter_num': self.iter_num,
                   'port_stats': port_stats,
                   'elapsed': elapsed})
        sleep = False
        while elapsed < self.polling_interval:
            self.port_manager.apply_config()
            # TODO(ivar): Verify optimal sleep time
            sleep = True
            time.sleep(min(self.config_apply_interval,
                           self.polling_interval - elapsed))
            elapsed = time.time() - start_time
        if not sleep:
            LOG.debug("Loop iteration exceeded interval "
                      "(%(polling_interval)s vs. %(elapsed)s)!",
                      {'polling_interval': self.polling_interval,
                       'elapsed': elapsed})
            # Still apply config at least once
            self.port_manager.apply_config()
        self.iter_num = self.iter_num + 1

    def rpc_loop(self, polling_manager):
        sync = True
        ports = set()
        ovs_restarted = False
        while self.run_daemon_loop:
            start = time.time()
            port_stats = {'regular': {'added': 0,
                                      'updated': 0,
                                      'removed': 0},
                          'ancillary': {'added': 0,
                                        'removed': 0}}
            LOG.debug("Agent rpc_loop - iteration:%d started",
                      self.iter_num)
            if sync:
                LOG.info("Agent out of sync with plugin!")
                ports.clear()
                sync = False
                polling_manager.force_polling()
            ovs_status = self.bridge_manager.check_bridge_status()
            if ovs_status == constants.OVS_RESTARTED:
                self.bridge_manager.setup_integration_bridge()
            elif ovs_status == constants.OVS_DEAD:
                # Agent doesn't apply any operations when ovs is dead, to
                # prevent unexpected failure or crash. Sleep and continue
                # loop in which ovs status will be checked periodically.
                self.loop_count_and_wait(start, port_stats)
                continue

            ovs_restarted |= (ovs_status == constants.OVS_RESTARTED)
            if self._agent_has_updates(polling_manager) or ovs_restarted:
                try:
                    ports, sync, ovs_restarted = self._main_loop(
                        ports, ovs_restarted, start, port_stats,
                        polling_manager, sync)
                except Exception:
                    LOG.exception("Error while processing VIF ports")
                    sync = True

            self.loop_count_and_wait(start, port_stats)

    def _main_loop(self, ports, ovs_restarted, start, port_stats,
                   polling_manager, sync):
        LOG.debug("Agent rpc_loop - iteration:%(iter_num)d - "
                  "starting polling. Elapsed:%(elapsed).3f",
                  {'iter_num': self.iter_num,
                   'elapsed': time.time() - start})
        # Save updated ports dict to perform rollback in
        # case resync would be needed, and then clear
        # self.updated_ports. As the greenthread should not yield
        # between these two statements, this will be thread-safe
        updated_ports_copy = self.updated_ports
        deleted_ports_copy = self.deleted_ports
        activated_bindings_copy = self.activated_bindings
        self.activated_bindings = set()
        updated_vrf_copy = self.updated_vrf
        self.updated_vrf = set()
        updated_snat_copy = self.updated_snat
        self.updated_snat = set()
        self.deleted_ports = set()
        self.updated_ports = set()
        try:
            reg_ports = (set() if ovs_restarted else ports)
            port_info = self.bridge_manager.scan_ports(
                reg_ports, updated_ports_copy, self.ep_manager)
            self._pending_replacements.update(port_info.get('replaced', ()))
            if self._pending_replacements:
                self.port_manager.unschedule_update(
                    self._pending_replacements)
            removed_eps = (self.ep_manager.get_registered_endpoints() -
                           port_info['current'])
            # Handle EP file persistence on restart for VPP
            removed_eps = self.bridge_manager.handle_removed_eps(
                self.ep_manager, removed_eps)
            port_info['removed'] = port_info.get(
                'removed', set()) | removed_eps | deleted_ports_copy

            vrf_info = updated_vrf_copy & set(self.ep_manager.vrf_dict.keys())
            port_info['vrf_updated'] = vrf_info
            snat_info = updated_snat_copy
            port_info['snat_updated'] = snat_info
            LOG.debug("Agent rpc_loop - iteration:%(iter_num)d - "
                      "port information retrieved. "
                      "Elapsed:%(elapsed).3f",
                      {'iter_num': self.iter_num,
                       'elapsed': time.time() - start})
            # Secure and wire/unwire VIFs and update their status
            # on Neutron server
            if (self._info_has_changes(port_info) or
                    self.sg_agent.firewall_refresh_needed() or
                    ovs_restarted):
                LOG.debug("Starting to process devices in:%s",
                          port_info)
                # If treat devices fails - must resync with plugin
                sync = self.process_network_ports(port_info, ovs_restarted)
                self.process_deactivated_bindings(port_info)
                self.process_activated_bindings(port_info,
                                                activated_bindings_copy)
                LOG.debug("Agent rpc_loop - iteration:%(iter_num)d - "
                          "ports processed. Elapsed:%(elapsed).3f",
                          {'iter_num': self.iter_num,
                           'elapsed': time.time() - start})
                port_stats['regular']['added'] = (
                    len(port_info.get('added', [])))
                port_stats['regular']['updated'] = (
                    len(port_info.get('updated', [])))
                port_stats['regular']['removed'] = (
                    len(port_info.get('removed', [])))
            ports = port_info['current']
            polling_manager.polling_completed()
            # Keep this flag in the last line of "try" block,
            # so we can sure that no other Exception occurred.
            if not sync:
                ovs_restarted = False
            return ports, sync, ovs_restarted
        except Exception:
            with excutils.save_and_reraise_exception():
                self.updated_ports |= updated_ports_copy
                self.deleted_ports |= deleted_ports_copy
                self.updated_vrf |= updated_vrf_copy
                self.updated_snat |= updated_snat_copy
                self.activated_bindings |= activated_bindings_copy

    def daemon_loop(self):
        with polling.get_polling_manager(
                self.minimize_polling,
                self.ovsdb_monitor_respawn_interval) as pm:
            self.rpc_loop(polling_manager=pm)

    def _handle_sigterm(self, signum, frame):
        LOG.debug("Agent caught SIGTERM, quitting daemon loop.")
        self.run_daemon_loop = False
        if self.quitting_rpc_timeout:
            self.set_rpc_timeout(self.quitting_rpc_timeout)

    def set_rpc_timeout(self, timeout):
        for rpc_api in (self.plugin_rpc, self.sg_plugin_rpc, self.state_rpc):
            rpc_api.client.timeout = timeout


def _parse_files(conf_files):
    sections = {}
    for filename in conf_files:
        parser = cfg.ConfigParser(filename, sections)
        try:
            parser.parse()
        except IOError:
            LOG.warning('IOError failure on %(file)s: %(exc)s',
                        {'file': filename,
                         'exc': '(file missing or permission issue?)'})
            continue
        except Exception as e:
            LOG.warning('Failed to parse file %(file)s: %(exc)s',
                        {'file': filename, 'exc': e})
    return [sections]


def create_agent_config_map(conf):
    agent_config = {}
    agent_config['epg_mapping_dir'] = conf.OPFLEX.epg_mapping_dir
    agent_config['as_mapping_dir'] = conf.OPFLEX.as_mapping_dir
    agent_config['snats_mapping_dir'] = conf.OPFLEX.snats_mapping_dir
    agent_config['distributed_snat_zone_min'] = (
        conf.OPFLEX.distributed_snat_zone_min)
    agent_config['distributed_snat_zone_max'] = (
        conf.OPFLEX.distributed_snat_zone_max)
    agent_config['distributed_snat_interface'] = (
        conf.OPFLEX.distributed_snat_interface)
    agent_config['opflex_networks'] = conf.OPFLEX.opflex_networks
    agent_config['vlan_networks'] = conf.OPFLEX.vlan_networks
    agent_config['endpoint_request_timeout'] = (
        conf.OPFLEX.endpoint_request_timeout)
    agent_config['config_apply_interval'] = conf.OPFLEX.config_apply_interval
    agent_config['internal_floating_ip_pool'] = (
        conf.OPFLEX.internal_floating_ip_pool)
    agent_config['internal_floating_ip6_pool'] = (
        conf.OPFLEX.internal_floating_ip6_pool)
    # DVR not supported
    agent_config['enable_distributed_routing'] = False
    # ARP responder not supported
    agent_config['arp_responder'] = False

    # read external-segment next-hop info
    es_info = {}
    parsed_files = _parse_files(cfg.CONF.config_file)
    for parsed_file in parsed_files:
        for parsed_item in list(parsed_file.keys()):
            if parsed_item.startswith('opflex_external_segment:'):
                es_name = parsed_item.split(':', 1)[1]
                if es_name:
                    es_info[es_name] = list(parsed_file[parsed_item].items())
    agent_config['external_segment'] = es_info
    try:
        agent_config['dhcp_domain'] = conf.dhcp_domain
    except cfg.NoSuchOptError:
        agent_config['dhcp_domain'] = conf.dns_domain
    agent_config['nat_mtu_size'] = conf.OPFLEX.nat_mtu_size
    agent_config['nested_domain_uplink_interface'] = (
            conf.OPFLEX.nested_domain_uplink_interface)
    agent_config['disable_security_group_for_nested_mode'] = (
            conf.OPFLEX.disable_security_group_for_nested_mode)
    return agent_config


def main():
    common_config.register_common_config_options()
    cfg.CONF.register_opts(ip_lib.OPTS)
    dhcp_config.register_agent_dhcp_opts(cfg.CONF)
    config.register_root_helper(cfg.CONF)
    common_config.init(sys.argv[1:])
    common_config.setup_logging()
    config.setup_privsep()
    q_utils.log_opt_values(LOG)

    agent_mode = cfg.CONF.OPFLEX.agent_mode
    if agent_mode == 'dvs':
        agent = main_dvs()
    elif agent_mode == 'dvs_no_binding':
        agent = main_dvs(no_binding=True)
    else:
        agent = main_opflex()
    if not agent:
        sys.exit(1)

    LOG.info("Agent initialized successfully, now running... ")
    agent.daemon_loop()


def agent_startup_helper(create_config_map_fn, agent_class, root_helper=None):
    try:
        agent_config = create_config_map_fn(cfg.CONF)
    except ValueError as e:
        LOG.error("Couldn't create config map (%s), Agent terminated!", e)
        return None

    try:
        if root_helper:
            agent = agent_class(root_helper, **agent_config)
        else:
            agent = agent_class(**agent_config)

    except RuntimeError as e:
        LOG.error("Couldn't create agent (%s), Agent terminated!", e)
        return None
    signal.signal(signal.SIGTERM, agent._handle_sigterm)
    return agent


def main_dvs(no_binding=False):
    dvs_agent = None
    try:
        dvs_agent = importlib.import_module(DVS_AGENT_MODULE)
    except ValueError as e:
        LOG.error(
            "Couldn't import DVS agent class (%s), Agent terminated!", e)
        return None

    def dummy_function(config, pg_cache=False):
        return {}

    if no_binding:
        dvs_agent.dvs_util.create_network_map_from_config = dummy_function

    class DVSAgentNoBinding(dvs_agent.DVSAgent):

        # Specialize the RPCs to be No-Ops
        def create_network(self, context, current, segment):
            pass

        def delete_network(self, context, current, segment):
            pass

        def network_delete(self, context, network_id):
            pass

        def update_network(self, context, current, segment, original):
            pass

        def bind_port(self, context, current,
                      network_segments, network_current):
            pass

        def post_update_port(self, context, current, original, segment):
            pass

        def delete_port(self, context, current, original, segment):
            pass

    if no_binding:
        agent_class = DVSAgentNoBinding
    else:
        agent_class = dvs_agent.DVSAgent

    create_config_map_fn = dvs_agent.create_agent_config_map
    agent = agent_startup_helper(create_config_map_fn, agent_class)

    return agent


def main_opflex():
    agent_class = GBPOpflexAgent
    root_helper = cfg.CONF.AGENT.root_helper
    create_config_map_fn = create_agent_config_map
    agent = agent_startup_helper(create_config_map_fn, agent_class,
                         root_helper=root_helper)

    # Start everything.
    LOG.info("Initializing metadata service ... ")
    helper = cfg.CONF.AGENT.root_helper
    metadata_mgr = as_metadata_manager.AsMetadataManager(LOG, helper)
    metadata_mgr.ensure_initialized()
    return agent


if __name__ == "__main__":
    main()
