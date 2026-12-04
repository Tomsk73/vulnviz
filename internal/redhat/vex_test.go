package redhat

import (
	"sort"
	"testing"
)

// A cut-down VEX document: one CVE that is fixed in one product, unfixed in
// several others in each of the ways Red Hat words it, and not affected in
// another.
const vexSample = `{
 "document": {"category": "csaf_vex", "title": "openssh: example"},
 "product_tree": {
  "branches": [{"category": "vendor", "name": "Red Hat", "branches": [
   {"category": "product_family", "name": "Red Hat Enterprise Linux", "branches": [
    {"category": "product_name", "name": "Red Hat Enterprise Linux 10", "product": {"name": "Red Hat Enterprise Linux 10", "product_id": "red_hat_enterprise_linux_10", "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:10"}}},
    {"category": "product_name", "name": "Red Hat Enterprise Linux 9", "product": {"name": "Red Hat Enterprise Linux 9", "product_id": "red_hat_enterprise_linux_9", "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:9"}}},
    {"category": "product_name", "name": "Red Hat Enterprise Linux 7", "product": {"name": "Red Hat Enterprise Linux 7", "product_id": "red_hat_enterprise_linux_7", "product_identification_helper": {"cpe": "cpe:/o:redhat:rhel_els:7"}}},
    {"category": "product_name", "name": "Red Hat Enterprise Linux AppStream (v. 9)", "product": {"name": "Red Hat Enterprise Linux AppStream (v. 9)", "product_id": "AppStream-9.4.0.Z.MAIN.EUS", "product_identification_helper": {"cpe": "cpe:/a:redhat:enterprise_linux:9::appstream"}}}]},
   {"category": "product_family", "name": "Red Hat OpenShift", "branches": [
    {"category": "product_name", "name": "Red Hat OpenShift Container Platform 4", "product": {"name": "Red Hat OpenShift Container Platform 4", "product_id": "red_hat_openshift_container_platform_4", "product_identification_helper": {"cpe": "cpe:/a:redhat:openshift:4"}}},
    {"category": "product_name", "name": "Some Old Product", "product": {"name": "Some Old Product", "product_id": "some_old_product"}}]},
   {"category": "architecture", "name": "src", "branches": [
    {"category": "product_version", "name": "openssh", "product": {"name": "openssh", "product_id": "openssh", "product_identification_helper": {"purl": "pkg:rpm/redhat/openssh?arch=src"}}},
    {"category": "product_version", "name": "logrotate.src", "product": {"name": "logrotate.src", "product_id": "logrotate.src", "product_identification_helper": {"purl": "pkg:rpm/redhat/logrotate?arch=src"}}},
    {"category": "product_version", "name": "gcc-toolset-13-binutils", "product": {"name": "gcc-toolset-13-binutils", "product_id": "gcc-toolset-13-binutils", "product_identification_helper": {"purl": "pkg:rpm/redhat/gcc-toolset-13-binutils?arch=src"}}},
    {"category": "product_version", "name": "libstdc++", "product": {"name": "libstdc++", "product_id": "libstdc++", "product_identification_helper": {"purl": "pkg:rpm/redhat/libstdc%2B%2B?arch=src"}}},
    {"category": "product_version", "name": "openshift/ose-rhel-coreos-8", "product": {"name": "openshift/ose-rhel-coreos-8", "product_id": "openshift/ose-rhel-coreos-8", "product_identification_helper": {"purl": "pkg:oci/ose-rhel-coreos-8?repository_url=registry.redhat.io/openshift/ose-rhel-coreos-8"}}},
    {"category": "product_version", "name": "legacy.src", "product": {"name": "legacy.src", "product_id": "legacy.src"}},
    {"category": "product_version", "name": "openssh-0:8.7p1-38.el9_4.1.src", "product": {"name": "openssh-0:8.7p1-38.el9_4.1.src", "product_id": "openssh-0:8.7p1-38.el9_4.1.src", "product_identification_helper": {"purl": "pkg:rpm/redhat/openssh@8.7p1-38.el9_4.1?arch=src"}}}]}]}],
  "relationships": [
   {"category": "default_component_of", "full_product_name": {"name": "a", "product_id": "AppStream-9.4.0.Z.MAIN.EUS:openssh-0:8.7p1-38.el9_4.1.src"}, "product_reference": "openssh-0:8.7p1-38.el9_4.1.src", "relates_to_product_reference": "AppStream-9.4.0.Z.MAIN.EUS"},
   {"category": "default_component_of", "full_product_name": {"name": "b", "product_id": "red_hat_enterprise_linux_10:openssh"}, "product_reference": "openssh", "relates_to_product_reference": "red_hat_enterprise_linux_10"},
   {"category": "default_component_of", "full_product_name": {"name": "c", "product_id": "red_hat_enterprise_linux_9:gcc-toolset-13-binutils"}, "product_reference": "gcc-toolset-13-binutils", "relates_to_product_reference": "red_hat_enterprise_linux_9"},
   {"category": "default_component_of", "full_product_name": {"name": "d", "product_id": "red_hat_enterprise_linux_9:libstdc++"}, "product_reference": "libstdc++", "relates_to_product_reference": "red_hat_enterprise_linux_9"},
   {"category": "default_component_of", "full_product_name": {"name": "e", "product_id": "red_hat_enterprise_linux_7:logrotate.src"}, "product_reference": "logrotate.src", "relates_to_product_reference": "red_hat_enterprise_linux_7"},
   {"category": "default_component_of", "full_product_name": {"name": "f", "product_id": "red_hat_openshift_container_platform_4:openshift/ose-rhel-coreos-8"}, "product_reference": "openshift/ose-rhel-coreos-8", "relates_to_product_reference": "red_hat_openshift_container_platform_4"},
   {"category": "default_component_of", "full_product_name": {"name": "g", "product_id": "some_old_product:legacy.src"}, "product_reference": "legacy.src", "relates_to_product_reference": "some_old_product"},
   {"category": "default_component_of", "full_product_name": {"name": "h", "product_id": "red_hat_enterprise_linux_7:openssh"}, "product_reference": "openssh", "relates_to_product_reference": "red_hat_enterprise_linux_7"}]},
 "vulnerabilities": [{
  "cve": "CVE-2024-6387",
  "ids": [{"system_name": "Red Hat Bugzilla ID", "text": "2294604"}],
  "product_status": {
   "fixed": ["AppStream-9.4.0.Z.MAIN.EUS:openssh-0:8.7p1-38.el9_4.1.src"],
   "known_affected": ["red_hat_enterprise_linux_10:openssh", "red_hat_enterprise_linux_9:gcc-toolset-13-binutils", "red_hat_enterprise_linux_9:libstdc++",
    "red_hat_enterprise_linux_7:logrotate.src", "red_hat_openshift_container_platform_4:openshift/ose-rhel-coreos-8", "not:in the tree"],
   "known_not_affected": ["red_hat_enterprise_linux_7:openssh"],
   "under_investigation": ["some_old_product:legacy.src"]},
  "remediations": [
   {"category": "vendor_fix", "details": "For details on how to apply this update ...", "product_ids": ["AppStream-9.4.0.Z.MAIN.EUS:openssh-0:8.7p1-38.el9_4.1.src"], "url": "https://access.redhat.com/errata/RHSA-2024:4312"},
   {"category": "workaround", "details": "Set LoginGraceTime to 0", "product_ids": ["red_hat_enterprise_linux_10:openssh", "AppStream-9.4.0.Z.MAIN.EUS:openssh-0:8.7p1-38.el9_4.1.src"]},
   {"category": "none_available", "details": "Affected", "product_ids": ["red_hat_enterprise_linux_10:openssh"]},
   {"category": "none_available", "details": "Fix deferred", "product_ids": ["red_hat_enterprise_linux_9:gcc-toolset-13-binutils", "red_hat_enterprise_linux_9:libstdc++"]},
   {"category": "no_fix_planned", "details": "Out of support scope", "product_ids": ["red_hat_enterprise_linux_7:logrotate.src"]},
   {"category": "no_fix_planned", "details": "Will not fix", "product_ids": ["red_hat_openshift_container_platform_4:openshift/ose-rhel-coreos-8"]}],
  "threats": [
   {"category": "impact", "details": "Important", "product_ids": ["red_hat_enterprise_linux_10:openssh", "red_hat_enterprise_linux_9:gcc-toolset-13-binutils"]},
   {"category": "impact", "details": "Low", "product_ids": ["red_hat_enterprise_linux_7:logrotate.src"]},
   {"category": "exploit_status", "details": "CISA: https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "product_ids": ["red_hat_enterprise_linux_10:openssh"]}]}]}`

func TestParseVEX(t *testing.T) {
	open, err := ParseVEX([]byte(vexSample))
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(open, func(i, j int) bool { return open[i].Ecosystem+open[i].Package < open[j].Ecosystem+open[j].Package })
	want := []Open{
		// A product without a CPE goes by its name; a component without an RPM purl by its own, less ".src".
		{"CVE-2024-6387", "Red Hat:Some Old Product", "legacy", StateInvestigating, "", "2294604", "low"},
		{"CVE-2024-6387", "Red Hat:enterprise_linux:10", "openssh", StateAffected, "Affected", "2294604", "high"},
		{"CVE-2024-6387", "Red Hat:enterprise_linux:9", "gcc-toolset-13-binutils", StateDeferred, "Fix deferred", "2294604", "high"},
		// A purl's name is percent-encoded; an entry no impact names takes the document's.
		{"CVE-2024-6387", "Red Hat:enterprise_linux:9", "libstdc++", StateDeferred, "Fix deferred", "2294604", "low"},
		// A container image goes by its repository.
		{"CVE-2024-6387", "Red Hat:openshift:4", "openshift/ose-rhel-coreos-8", StateWontFix, "Will not fix", "2294604", "low"},
		{"CVE-2024-6387", "Red Hat:rhel_els:7", "logrotate", StateOutOfSupport, "Out of support scope", "2294604", "low"},
	}
	if len(open) != len(want) {
		t.Fatalf("got %d open entries, want %d: %+v", len(open), len(want), open)
	}
	for i, w := range want {
		if open[i] != w {
			t.Errorf("entry %d:\n got  %+v\n want %+v", i, open[i], w)
		}
	}
}

func TestParseVEXNothingOpen(t *testing.T) {
	// The common case: everything fixed or not affected. The product tree is
	// not even decoded, so a broken one does not matter.
	const doc = `{"product_tree": {"branches": "not a list"},
	 "vulnerabilities": [{"cve": "CVE-2025-1", "product_status": {"fixed": ["a:b"], "known_not_affected": ["c:d"]}}]}`
	open, err := ParseVEX([]byte(doc))
	if err != nil || len(open) != 0 {
		t.Fatalf("got %+v, %v", open, err)
	}
	if _, err := ParseVEX([]byte(`{"vulnerabilities": [`)); err == nil {
		t.Error("expected an error for truncated JSON")
	}
	// Something open in a document whose tree cannot be read is an error, not
	// silently nothing.
	if _, err := ParseVEX([]byte(`{"product_tree": {"branches": "not a list"}, "vulnerabilities": [{"cve": "CVE-2025-1", "product_status": {"known_affected": ["a:b"]}}]}`)); err == nil {
		t.Error("expected an error for an unreadable product tree")
	}
}

func TestRemediationState(t *testing.T) {
	for _, c := range []struct{ category, details, state string }{
		{"none_available", "Affected", StateAffected},
		{"none_available", "Fix deferred", StateDeferred},
		{"no_fix_planned", "Will not fix", StateWontFix},
		{"no_fix_planned", "Out of support scope", StateOutOfSupport},
		// Wording Red Hat has not used so far falls back on the category.
		{"none_available", "Something new", StateAffected},
		{"no_fix_planned", "Something new", StateWontFix},
		{"vendor_fix", "For details on how to apply this update", ""},
		{"workaround", "Disable the module", ""},
	} {
		state, _, ok := remediationState(c.category, c.details)
		if state != c.state || ok != (c.state != "") {
			t.Errorf("%s / %s: got %q %v, want %q", c.category, c.details, state, ok, c.state)
		}
	}
}
