package graph

import (
	"strconv"

	"github.com/Virgula0/app-listener/internal/forensics"
)

func nodeID(kind NodeKind, key string) NodeID { return NodeID(kind.String() + "/" + key) }

func ExeID(k forensics.InodeKey) NodeID { return nodeID(NodeExe, k.String()) }

// ProcID keys on (boot, pid, start time); an unresolved StartTime 0 is its own node.
func ProcID(k forensics.ProcKey) NodeID {
	return nodeID(NodeProc, k.BootID+"/"+strconv.FormatUint(uint64(k.PID), 10)+"/"+
		strconv.FormatUint(k.StartTime, 10))
}

func FileID(k forensics.InodeKey) NodeID { return nodeID(NodeFile, k.String()) }

func ResourceID(name string) NodeID { return nodeID(NodeResource, name) }

func EndpointID(endpoint string, proto uint32) NodeID {
	return nodeID(NodeEndpoint, endpoint+"/"+strconv.FormatUint(uint64(proto), 10))
}

func DomainID(name string) NodeID { return nodeID(NodeDomain, name) }

func UnixPeerID(name string) NodeID { return nodeID(NodeUnixPeer, name) }
