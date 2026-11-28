package server

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/internal/pkg/table"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

func TestT11StructuredAddPathRejectsZeroCountASPath(t *testing.T) {
	s := startContextServer(t)
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("203.0.113.0/25"))
	if err != nil {
		t.Fatal(err)
	}
	nextHop, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.12.1"))
	if err != nil {
		t.Fatal(err)
	}
	path, err := apiutil.NewPath(bgp.RF_IPv4_UC, nlri, false, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{
			bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, nil),
		}),
		nextHop,
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	service := &server{bgpServer: s, shared: s.shared}
	_, err = service.AddPath(context.Background(), &api.AddPathRequest{
		TableType: api.TableType_TABLE_TYPE_GLOBAL,
		Path:      path,
	})
	if err != nil {
		t.Logf("management API rejected the invalid AS_PATH: %v", err)
		return
	}
	stored := s.globalRib.GetPathList(table.GLOBAL_RIB_NAME, 0, []bgp.Family{bgp.RF_IPv4_UC})
	if len(stored) != 1 {
		t.Fatalf("AddPath returned success but global RIB has %d paths", len(stored))
	}
	messages := table.CreateUpdateMsgFromPaths(stored)
	if len(messages) != 1 {
		t.Fatalf("stored path generated %d UPDATE messages", len(messages))
	}
	wire, err := messages[0].Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, parseErr := bgp.ParseBGPMessage(wire); parseErr != nil {
		t.Fatalf("AddPath accepted a route and serialized a wire UPDATE rejected by the receive parser: %v; wire=%x", parseErr, wire)
	}
}
