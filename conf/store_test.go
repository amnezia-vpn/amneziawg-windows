/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 */

package conf

import (
	"reflect"
	"sync/atomic"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// isolateStore keeps test profiles and the writer's temporary files on the
// same volume, outside the installed application's configuration directory.
// The path and descriptor caches are process-wide. Do not run in parallel.
func isolateStore(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	oldRoot, oldDir := cachedRootDir, cachedConfigFileDir
	oldSD := atomic.LoadPointer(&encryptedFileSd)
	t.Cleanup(func() {
		cachedRootDir, cachedConfigFileDir = oldRoot, oldDir
		atomic.StorePointer(&encryptedFileSd, oldSD)
	})
	PresetRootDirectory(dir)
	cachedConfigFileDir = ""

	// Use the actual service descriptor when running as LocalSystem. A
	// standard user cannot assign SYSTEM ownership. Restrict just the test
	// file to the current account and keep the real DPAPI and file writer.
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		atomic.StorePointer(&encryptedFileSd, nil)
		return
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	atomic.StorePointer(&encryptedFileSd, unsafe.Pointer(sd))
}

func TestStorage(t *testing.T) {
	isolateStore(t)
	c, err := FromWgQuick(testInput, "golangTest")
	if err != nil {
		t.Errorf("Unable to parse test config: %s", err.Error())
		return
	}

	err = c.Save(false)
	if err != nil {
		t.Fatalf("Unable to save config: %s", err.Error())
	}

	configs, err := ListConfigNames()
	if err != nil {
		t.Errorf("Unable to list configs: %s", err.Error())
	}

	found := false
	for _, name := range configs {
		if name == "golangTest" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Unable to find saved config in list")
	}

	loaded, err := LoadFromName("golangTest")
	if err != nil {
		t.Errorf("Unable to load config: %s", err.Error())
		return
	}

	if !reflect.DeepEqual(loaded, c) {
		t.Error("Loaded config is not the same as saved config")
	}

	k, err := NewPrivateKey()
	if err != nil {
		t.Fatalf("Unable to generate new private key: %s", err.Error())
	}
	c.Interface.PrivateKey = *k

	err = c.Save(true)
	if err != nil {
		t.Fatalf("Unable to save config a second time: %s", err.Error())
	}

	loaded, err = LoadFromName("golangTest")
	if err != nil {
		t.Errorf("Unable to load config a second time: %s", err.Error())
		return
	}

	if !reflect.DeepEqual(loaded, c) {
		t.Error("Second loaded config is not the same as second saved config")
	}

	err = DeleteName("golangTest")
	if err != nil {
		t.Errorf("Unable to delete config: %s", err.Error())
	}

	configs, err = ListConfigNames()
	if err != nil {
		t.Errorf("Unable to list configs: %s", err.Error())
	}
	found = false
	for _, name := range configs {
		if name == "golangTest" {
			found = true
			break
		}
	}
	if found {
		t.Error("Config wasn't actually deleted")
	}
}
