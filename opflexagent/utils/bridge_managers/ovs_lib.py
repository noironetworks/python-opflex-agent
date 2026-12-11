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

import contextlib

from neutron.agent.common import ovs_lib

from neutron.plugins.ml2.drivers.openvswitch.agent.common import config
from opflexagent import config  # noqa
from oslo_log import log as logging


INVALID_OFPORT = ovs_lib.INVALID_OFPORT
UNASSIGNED_OFPORT = ovs_lib.UNASSIGNED_OFPORT
LOG = logging.getLogger(__name__)


class OVSBridge(ovs_lib.OVSBridge):

    def __init__(self, *args, **kwargs):
        self._transaction = None
        super(OVSBridge, self).__init__(*args, **kwargs)

    def get_vif_port_rows(self):
        """Return eligible Interface row identities grouped by port ID."""
        ports = {}
        results = self.get_ports_attributes(
            'Interface', columns=['_uuid', 'name', 'external_ids', 'ofport'],
            if_exists=True)
        for result in results:
            if result['ofport'] == UNASSIGNED_OFPORT:
                LOG.warning("Found not yet ready openvswitch port: %s",
                            result['name'])
            elif result['ofport'] == INVALID_OFPORT:
                LOG.warning("Found failed openvswitch port: %s",
                            result['name'])
            elif 'attached-mac' in result['external_ids']:
                port_id = self.portid_from_external_ids(result['external_ids'])
                if port_id:
                    ports.setdefault(port_id, set()).add(str(result['_uuid']))
        return ports

    @contextlib.contextmanager
    def ovsdb_transaction(self):
        """Context manager for ovsdb transaction.

        The object caches whether its already in transaction and if it is, the
        original transaction is returned.  This behavior enables calling
        manager several times while always getting the same transaction.
        """
        try:
            if self._transaction:
                yield self._transaction
        except AttributeError:
            pass
        else:
            with self.ovsdb.transaction() as txn:
                self._transaction = txn
                try:
                    yield txn
                finally:
                    self._transaction = None


class FakeOVSBridge(OVSBridge):

    def get_vif_port_by_id(self, port_id):
        return ovs_lib.VifPort(port_id, None, port_id, None, self)
