package lifecycle

import "strings"

// builds maps the product part of a package name to the catalogue's product,
// where the package is a build, a flavour or a component of a product that
// the catalogue lists under another name. Two products separated by a comma
// are looked in in that order. Every entry is there because a package in
// Chainguard's feed needs it.
var builds = map[string]string{
	// Kernel builds for one platform each. Not every linux-* package is one:
	// linux-raspberry-pi-4 is named after the board.
	"linux-server": "linux", "linux-desktop": "linux", "linux-aws": "linux", "linux-gcp": "linux", "linux-azure": "linux", "linux-qemu": "linux",
	"linux-vmware": "linux", "linux-firecracker": "linux", "linux-microvm": "linux",
	// Java builds. OpenJDK itself follows the community update releases,
	// which Eclipse Temurin's cycles track; Oracle's own builds of it end six
	// months after each release, and are only looked at for the releases
	// Temurin never built (9, 10, 12 to 15).
	"openjdk": "eclipse-temurin,openjdk-builds-from-oracle", "adoptium-openjdk": "eclipse-temurin",
	"corretto": "amazon-corretto", "zulu": "azul-zulu", "liberica": "bellsoft-liberica", "graalvm": "graalvm-ce",
	// Go toolchain builds.
	"go-fips-md5": "go",
	// Products the catalogue names after their foundation or vendor.
	"airflow": "apache-airflow", "airflow-core": "apache-airflow", "hadoop": "apache-hadoop", "spark": "apache-spark", "kafka": "apache-kafka",
	"cassandra": "apache-cassandra", "flink": "apache-flink", "maven": "apache-maven", "loki": "grafana-loki", "vault": "hashicorp-vault",
	"docker": "docker-engine", "dockerd": "docker-engine", "mongo": "mongodb", "mongod": "mongodb", "influxd": "influxdb",
	"sonarqube": "sonarqube-community", "rabbitmq-server": "rabbitmq", "firefox-esr": "firefox",
	// Components released with their product, under its version.
	"kubectl": "kubernetes", "kubelet": "kubernetes", "kubeadm": "kubernetes", "kube-proxy": "kubernetes", "kube-apiserver": "kubernetes",
	"kube-controller-manager": "kubernetes", "kube-scheduler": "kubernetes", "kube-conformance": "kubernetes",
	"istioctl": "istio", "ztunnel": "istio", "calicoctl": "calico", "cilium-envoy": "cilium", "kyvernopre": "kyverno", "kumactl": "kuma",
	"gitaly": "gitlab", "gitaly-backup": "gitlab", "gitaly-config": "gitlab", "opensearch-dashboards": "opensearch",
	"clickhouse-keeper": "clickhouse", "apache-nifi-registry": "apache-nifi",
	"aspnet": "dotnet", "dotnet-sdk": "dotnet", "rancher-agent": "rancher",
	"filebeat": "beats", "metricbeat": "beats", "heartbeat": "beats", "auditbeat": "beats", "cloudbeat": "beats", "elastic-agent": "beats",
	"fleet-server": "beats", "apm-server": "beats",
	// Kubernetes distributions, which keep to the upstream release's lifetime.
	"k3s": "kubernetes", "k3s-static": "kubernetes", "k3s-multicall": "kubernetes", "rke2-runtime": "kubernetes",
	// Packages of another project's sources, under that project's version.
	"eco-java-gradle": "gradle", "torchaudio-ffmpeg-tarballs": "ffmpeg",
}

// family is a name prefix under which the packages are components of one
// product, released with it and named after its version stream
// (calico-typhad-3.30, gitlab-workhorse-ce-18.8). except lists the names
// under the prefix that are projects of their own.
type family struct {
	prefix, product string
	except          []string
}

func (f family) has(name string) bool {
	if !strings.HasPrefix(name, f.prefix) {
		return false
	}
	for _, x := range f.except {
		if strings.HasPrefix(name, x) {
			return false
		}
	}
	return true
}

var families = []family{
	{prefix: "gitlab-", product: "gitlab"},
	{prefix: "calico-", product: "calico"},
	{prefix: "cert-manager-", product: "cert-manager", except: []string{"cert-manager-package"}},
	{prefix: "argo-workflow", product: "argo-workflows"},
	{prefix: "knative-", product: "knative"},
	{prefix: "istio-", product: "istio"},
	{prefix: "kyverno-", product: "kyverno", except: []string{"kyverno-policy-reporter"}},
	{prefix: "dapr-", product: "dapr"},
	{prefix: "kuma-", product: "kuma", except: []string{"kuma-coredns"}},
	{prefix: "longhorn-", product: "longhorn"},
	{prefix: "eks-distro-kube-", product: "kubernetes"},
	{prefix: "rke2-runtime-", product: "kubernetes"},
}

// Flavours of a product: a prefix or suffix on the product's name that does
// not change which upstream version the package is built from.
var (
	flavourPrefixes = []string{"commercial-", "cof-", "eco-python-", "eco-", "bitnami-", "iamguarded-", "cg-"}
	flavourSuffixes = []string{"-fips", "-msft", "-slim", "-openssl", "-jipher", "-bcfips", "-boringcrypto", "-cuda", "-compat", "-base", "-oss", "-ce", "-ee",
		"-core", "-community", "-default-jvm", "-default-jdk", "-jre", "-jdk", "-dev", "-doc", "-minimal", "-libs", "-tarballs", "-privileged", "-noble",
		"-server", "-client", "-cli"}
)
