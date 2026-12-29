package secrets

import (
	"fmt"
	"time"

	svcctl "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/367abb81-9844-35f1-ad32-98f038001003/2.0"
	svcctlfunctions "github.com/TheManticoreProject/Manticore/network/dcerpc/interfaces/367abb81-9844-35f1-ad32-98f038001003/2.0/functions"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/ndr"
	dcerpcclient "github.com/TheManticoreProject/Manticore/network/dcerpc/v5/client"
	msscmr "github.com/TheManticoreProject/Manticore/windows/protocols/ms-scmr"

	gofenrirsmb "github.com/0xbbuddha/GoFenrir/protocols/smb"
)

// serviceNoChange is SERVICE_NO_CHANGE: leave that config field untouched.
const serviceNoChange = 0xffffffff

// enableRemoteRegistry makes sure the RemoteRegistry service is running so the
// winreg pipe is reachable, and returns a cleanup func that restores the prior
// state (stop if we started it, re-disable if we enabled it). This mirrors how
// common tooling handles a stopped or trigger-start RemoteRegistry.
func enableRemoteRegistry(session *gofenrirsmb.Session) (func(), error) {
	if err := session.TreeConnect("IPC$"); err != nil {
		return nil, fmt.Errorf("IPC$: %w", err)
	}
	transport, err := session.Client.RPCTransport(svcctl.PipeName)
	if err != nil {
		return nil, fmt.Errorf("open svcctl pipe: %w", err)
	}
	rpc := dcerpcclient.NewClient(transport)
	if err := rpc.Bind(svcctl.SyntaxID()); err != nil {
		rpc.Close()
		return nil, fmt.Errorf("svcctl bind: %w", err)
	}

	scm, err := svcctlfunctions.ROpenSCManagerW(rpc, nil, nil, ndr.DWORD(svcctl.ScManagerAllAccess))
	if err != nil {
		rpc.Close()
		return nil, fmt.Errorf("OpenSCManager: %w", err)
	}
	access := ndr.DWORD(svcctl.ServiceQueryStatus | svcctl.ServiceStart | svcctl.ServiceQueryConfig | svcctl.ServiceChangeConfig)
	hSvc, err := svcctlfunctions.ROpenServiceW(rpc, scm, ndr.WSTR("RemoteRegistry"), access)
	if err != nil {
		svcctlfunctions.RCloseServiceHandle(rpc, scm)
		rpc.Close()
		return nil, fmt.Errorf("open RemoteRegistry service: %w", err)
	}

	wasDisabled := false
	if cfg, _, qerr := svcctlfunctions.RQueryServiceConfigW(rpc, hSvc, 8192); qerr == nil {
		if uint32(cfg.DwStartType) == svcctl.ServiceDisabled {
			wasDisabled = true
			setStartType(rpc, hSvc, svcctl.ServiceDemandStart)
		}
	}

	wasStopped := false
	if st, serr := svcctlfunctions.RQueryServiceStatus(rpc, hSvc); serr == nil {
		wasStopped = uint32(st.DwCurrentState) == svcctl.ServiceStopped
	}

	done := func() {
		if wasStopped {
			svcctlfunctions.RControlService(rpc, hSvc, ndr.DWORD(svcctl.ServiceControlStop))
		}
		if wasDisabled {
			setStartType(rpc, hSvc, svcctl.ServiceDisabled)
		}
		svcctlfunctions.RCloseServiceHandle(rpc, hSvc)
		svcctlfunctions.RCloseServiceHandle(rpc, scm)
		rpc.Close()
	}

	if wasStopped {
		if err := svcctlfunctions.RStartServiceW(rpc, hSvc, 0, nil); err != nil {
			done()
			return nil, fmt.Errorf("start RemoteRegistry: %w", err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if st, err := svcctlfunctions.RQueryServiceStatus(rpc, hSvc); err == nil &&
				uint32(st.DwCurrentState) == svcctl.ServiceRunning {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
	}

	return done, nil
}

// setStartType changes only the service start type, leaving other config intact.
func setStartType(rpc ndr.Invoker, hSvc msscmr.LPSC_RPC_HANDLE, startType uint32) {
	svcctlfunctions.RChangeServiceConfigW(rpc, hSvc,
		serviceNoChange, ndr.DWORD(startType), serviceNoChange,
		nil, nil, nil, []uint8{}, 0, nil, []uint8{}, 0, nil)
}
