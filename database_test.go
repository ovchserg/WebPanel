package main

import (
	"slices"
	"strings"
	"testing"
)

func TestDatabaseAccountsAndCredentials(t *testing.T) {
	sites := []site{
		{ID: "wp0123456789ab", Database: true, Password: "legacy"},
		{DBName: "site_db", DBUser: "app_user", Database: true, Password: "old"},
		{DBName: "other_db", DBUser: "app_user", Database: true, Password: "old", DeletedAt: "archived"},
		{ID: "nodatabase"},
	}
	if sites[0].DatabaseName() != sites[0].ID || sites[0].DatabaseUser() != sites[0].ID ||
		!slices.Equal(databaseUsers(sites), []string{"app_user", sites[0].ID}) {
		t.Fatal("incorrect MySQL names or user list")
	}
	password := ` space с #;\'" `
	if err := validateDatabasePassword(password); err != nil {
		t.Fatal(err)
	}
	if got := string(mysqlClientOptions("app_user", password)); got != "[client]\nuser=app_user\npassword=\""+` space с #;\\'\" `+"\"\n" {
		t.Fatalf("incorrect option-file quoting: %q", got)
	}
	rememberDatabasePassword(sites, "app_user", password)
	if sites[0].Password != "legacy" || sites[1].Password != password || sites[2].Password != password || sites[3].Password != "" {
		t.Fatal("password was not updated for exactly the sites using this MySQL account")
	}
	for _, p := range []string{"", "   ", "before\nafter", "before\x00after", strings.Repeat("x", 256)} {
		if validateDatabasePassword(p) == nil {
			t.Error("accepted an invalid database password")
		}
	}
	if databaseGrantTarget("site_db", false) != "`site\\_db`.*" || databaseGrantTarget("site_db", true) != "`site_db`.*" {
		t.Fatal("schema names in grants must be literal with and without partial revokes")
	}
}

func TestRejectInvalidDatabaseCreation(t *testing.T) {
	sites := []site{{DBName: "site_db", DBUser: "app_user", Database: true, DeletedAt: "archived"}, {}}
	for _, a := range []action{
		{DBName: "site_db", DBUser: "app_user", DBPassword: "password"},
		{DBName: "invalid`name", NewDBUser: "new_user", DBPassword: "password"},
		{DBName: "db", NewDBUser: "app_user", DBPassword: "password"},
		{DBName: "db", DBUser: "root", DBPassword: "password"},
		{DBName: "db", NewDBUser: "new_user"},
	} {
		if _, err := provisionDatabase(&sites[1], a, sites, func() error { t.Fatal("invalid request saved state"); return nil }); err == nil {
			t.Error("invalid creation request succeeded")
		}
	}
}
