//go:build windows

package hostsvc

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/frdp/core/internal/winrdp"
)

const (
	sePrivilegeEnabled                 = 0x00000002
	fileAllAccess  windows.ACCESS_MASK = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1FF
)

func resolveProgramDataDir() string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil && strings.TrimSpace(p) != "" {
		return p
	}
	pd := strings.TrimSpace(os.Getenv("ProgramData"))
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return pd
}

// RejectReparsePoint returns an error if path exists and is an NTFS symlink, mount point, or junction.
func RejectReparsePoint(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("路径为空")
	}
	ptr, err := windows.UTF16PtrFromString(trimmed)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
			return nil
		}
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("出于安全限制，拒绝操作符号链接或联接点路径: %s", trimmed)
	}
	return nil
}

func enableProcessPrivilege(privName string) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return
	}
	defer token.Close()

	var luid windows.LUID
	namePtr, err := windows.UTF16PtrFromString(privName)
	if err != nil {
		return
	}
	if err := windows.LookupPrivilegeValue(nil, namePtr, &luid); err != nil {
		return
	}

	tp := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges: [1]windows.LUIDAndAttributes{
			{
				Luid:       luid,
				Attributes: sePrivilegeEnabled,
			},
		},
	}
	_ = windows.AdjustTokenPrivileges(token, false, &tp, uint32(unsafe.Sizeof(tp)), nil, nil)
}

func applyProtectedSecurity(targetPath string, isDir bool, allowAuthUsersRead bool) error {
	cleanPath := filepath.Clean(strings.TrimSpace(targetPath))
	if cleanPath == "" || cleanPath == "." {
		return fmt.Errorf("无效的 ACL 目标路径")
	}
	if err := RejectReparsePoint(cleanPath); err != nil {
		return err
	}

	sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("创建 SYSTEM SID 失败: %w", err)
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("创建 Administrators SID 失败: %w", err)
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(sysSID)
	pinner.Pin(adminSID)

	// Directories receive (OI)(CI) inheritance; files MUST use NO_INHERITANCE (0).
	inheritance := uint32(windows.NO_INHERITANCE)
	if isDir {
		inheritance = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	}

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: fileAllAccess,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(sysSID),
			},
		},
		{
			AccessPermissions: fileAllAccess,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_ALIAS,
				TrusteeValue: windows.TrusteeValueFromSID(adminSID),
			},
		},
	}

	if allowAuthUsersRead {
		authSID, err := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
		if err != nil {
			return fmt.Errorf("创建 Authenticated Users SID 失败: %w", err)
		}
		pinner.Pin(authSID)

		readMask := windows.ACCESS_MASK(windows.FILE_GENERIC_READ)
		if isDir {
			readMask = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE
		}
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: readMask,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(authSID),
			},
		})
	}

	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("构建安全 DACL 失败: %w", err)
	}

	// Reclaim NTFS ownership to BUILTIN\Administrators when running elevated/SYSTEM so a
	// pre-created folder owned by a standard user cannot retain implicit WRITE_DAC rights.
	if winrdp.IsAdmin() {
		enableProcessPrivilege("SeTakeOwnershipPrivilege")
		enableProcessPrivilege("SeRestorePrivilege")
		if oerr := windows.SetNamedSecurityInfo(
			cleanPath,
			windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION,
			adminSID,
			nil,
			nil,
			nil,
		); oerr != nil {
			return fmt.Errorf("重置 NTFS 所有者为 Administrators 失败 (%s): %w", cleanPath, oerr)
		}
	}

	if derr := windows.SetNamedSecurityInfo(
		cleanPath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); derr != nil {
		return fmt.Errorf("设置受保护 NTFS DACL 失败 (%s): %w", cleanPath, derr)
	}
	return nil
}

// HardenAdminDir locks dirPath strictly to SYSTEM + Administrators (Owner + Protected DACL)
// and rejects NTFS reparse points. Used for C:\ProgramData\FRDP and elevated self-update staging.
func HardenAdminDir(dirPath string) error {
	if err := RejectReparsePoint(dirPath); err != nil {
		return err
	}
	if err := os.MkdirAll(dirPath, 0o700); err != nil {
		return err
	}
	return applyProtectedSecurity(dirPath, true, false)
}

// HardenAdminFile locks filePath strictly to SYSTEM + Administrators (Owner + Protected DACL, NO_INHERITANCE).
func HardenAdminFile(filePath string) error {
	return applyProtectedSecurity(filePath, false, false)
}
