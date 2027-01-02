# Compatibility

What each release runs on and what it can assess. "Assessed" means installed packages are matched against vulnerability advisories; everything else listed under hosts is inventoried and shown as an evaluation gap, never as clean.

## Server

| | Supported |
|---|---|
| Install | Docker Engine 24+ with the Compose plugin, or Kubernetes with the Helm chart in `deploy/helm` |
| Images | `ghcr.io/stackurity/stackurity` for linux/amd64 and linux/arm64 |
| Database | PostgreSQL 16 or later (Compose ships 17). Row-level security is used for workspace isolation; on managed databases where the login role cannot create roles, the table owner's FORCE ROW LEVEL SECURITY applies instead |
| Replicas | One or more against one database (0.2+). Upgrade by stopping every replica first; the Helm chart's default `Recreate` strategy does this |
| Minimum size | 2 CPU, 2 GB memory, 10 GB disk for a few hundred assets |

## Agent

Release binaries: linux/amd64, linux/arm64, windows/amd64, darwin/amd64 and darwin/arm64. The host collector reads Linux, Windows and macOS (see [macOS](#macos)).

| Host | Inventory | Vulnerabilities assessed | Source |
|---|---|---|---|
| Debian | dpkg | Yes | OSV (Debian) |
| Ubuntu | dpkg | Yes, Ubuntu Pro fixes labelled; FIPS builds matched against the FIPS channels | OSV (Ubuntu) |
| Alpine | apk | Yes | OSV (Alpine) |
| Rocky Linux, AlmaLinux | rpm | Yes (Rocky by source package) | OSV |
| Red Hat Enterprise Linux | rpm | Yes, main stream of each major release (0.2+), each minor release from RHEL 10 | OSV (Red Hat) |
| SUSE Linux Enterprise | rpm | Yes, LTSS fixes labelled (0.2+), and fixes only published for SAP or HPC products | OSV (SUSE) |
| openSUSE Leap | rpm | Yes (0.2+) | OSV (openSUSE) |
| Amazon Linux 2023 and 2 | rpm | Yes (0.2+); Amazon Linux 2 extras topics with a version line | ALAS from Amazon's repositories |
| Oracle Linux 7, 8, 9 and 10 (and 6) | rpm | Yes: the Unbreakable Enterprise Kernel per line, module streams named by version, Ksplice and FIPS builds against their own fixes; see [Oracle Linux](#oracle-linux) | ELSA (OVAL) from `linux.oracle.com` |
| CentOS, Fedora, Amazon Linux 1, Oracle Linux 5 | rpm | No: evaluation gap | |
| Windows 10, 11, Server 2016, 2019, 2022, 2025 | Registry (installed programs, OS build) | Operating system vulnerabilities through cumulative updates: the build and update revision against Microsoft's fixed builds, one finding per missing CVE naming its update (KB); see [Windows missing updates](#windows-missing-updates). Lifecycle for the operating system (see [Windows end of life](#windows-end-of-life)). Installed programs of the curated catalogue (Chrome, Edge, Firefox, 7-Zip, Acrobat, .NET and others) are matched against their vendor's advisories or NVD; others are coverage gaps with the reason (see [Windows programs](#windows-programs)). Per-user installs, installed KBs and Store apps are unsupported coverage; hotpatched hosts, .NET Framework, Office and servicing stack updates are not evaluated | Microsoft Security Update Guide (MSRC CVRF); Mozilla's security advisories; NVD; endoflife.date `windows-server`, `windows` |
| Windows Server 2012 R2 and older, Windows 7, 8, 8.1 | Registry | No: lifecycle only; paid Extended Security Updates are not evaluated (unsupported coverage) | endoflife.date |
| macOS 10.15 and later (Intel and Apple silicon) | `SystemVersion.plist`; applications' `Info.plist` in `/Applications` and `~/Applications`; Homebrew kegs and casks (`/opt/homebrew`, `/usr/local`); runtimes and JDKs from files; global npm and pip packages | Operating system: no (Apple's fixes are not read; unsupported coverage), lifecycle only. Global npm and pip packages: yes. Runtimes (Homebrew's Node.js, Python, PostgreSQL and others, nvm, pyenv, rbenv, asdf, python.org, JDKs): lifecycle only, except Homebrew's nginx and Node.js, which are also matched against NVD. Applications and other Homebrew packages: inventory only (unsupported coverage). See [macOS](#macos) | endoflife.date `macos`; OSV (npm, PyPI) |
| Runtimes outside a package manager | Detected | nginx Open Source (a source build, the nginx in a container image such as an ingress controller's, Homebrew's), Node.js (the official `node` images, nvm, a tarball, Homebrew's), PHP (the official `php` images, a source build, Homebrew's), Apache Tomcat (the official `tomcat` images, tarballs in `/opt`) and Apache HTTP Server (the official `httpd` images, a source build): by the release it reports against NVD, see [nginx outside a package manager](#nginx-outside-a-package-manager), [Node.js outside a package manager](#nodejs-outside-a-package-manager), [PHP outside a package manager](#php-outside-a-package-manager), [Tomcat outside a package manager](#tomcat-outside-a-package-manager) and [Apache httpd outside a package manager](#apache-httpd-outside-a-package-manager). Others: no, lifecycle only | NVD (nginx, Node.js, PHP, Tomcat, Apache httpd); endoflife.date |
| WordPress plugins and themes on a deployed site | `Version` header of the plugin's main `.php` file (also single-file and must-use plugins) or the theme's `style.css` | No: latest release only, from wordpress.org (`releases:wordpress.org`); vulnerabilities are not matched yet | wordpress.org plugin and theme info APIs |
| WordPress core on a deployed site | `$wp_version` in `wp-includes/version.php` | No CVE matching: no vulnerability source Stackurity reads lists WordPress core with version ranges (OSV has no WordPress ecosystem; NVD is read only for the Windows program catalogue). Lifecycle, and a finding for a version behind its supported branch's latest release, since WordPress point releases are its security releases (WordPress only) | endoflife.date `wordpress` |
| OpenMage (Magento 1 LTS) on a deployed site | Its release in `app/Mage.php` (`getOpenMageVersionInfo()`), or `openmage/magento-lts` in `composer.lock` or `vendor/composer/installed.json` when a project requires it | Yes: OSV's Packagist records and Stackurity's [curated records](#advisories-osv-does-not-tie-to-a-package-yet) for `openmage/magento-lts`. Magento 1 itself is not identified | |
| SPIP on a deployed site | Its release in `ecrire/inc_version.php` (`$spip_version_branche`; SPIP 5's `ecrire/src/SpipVersion.php`), or `spip/ecrire` in `composer.lock` or `vendor/composer/installed.json`, which SPIP 4.4's release archive ships | Yes: Stackurity's [curated records](#advisories-osv-does-not-tie-to-a-package-yet) for `spip/spip` and `spip/ecrire` (OSV has no SPIP records). SPIP plugins are not identified | |
| Adminer copied into a site (the single-file release, often renamed; the official `adminer` image's `/var/www/html/adminer.php`) | The `@version` in the header comment that starts Adminer's release file, among an application's top-level `.php` files, or among a repository's `.php` files in repository scans and `stackurity scan`; or `vrana/adminer` in `composer.lock` or `vendor/composer/installed.json` | Yes: OSV's Packagist records and Stackurity's [curated records](#advisories-osv-does-not-tie-to-a-package-yet) for `vrana/adminer`. Adminer Editor is not identified | |
| Movable Type on a deployed site (unpacked into a web root or cgi-bin) | Its release in `lib/MT.pm` beside `mt.cgi`, see [Java web applications](#java-web-applications) | Yes: by release against NVD (`nvd:java-apps`, product `sixapart:movable_type`), including CVE-2026-139968 and CVE-2026-125615 (known exploited). Installs in `/usr/lib/cgi-bin` and `/usr/local/apache2/cgi-bin` are found too; Movable Type Premium's own 2.x releases and PowerCMS are not matched | NVD |
| GLPI on a deployed site (unpacked into a web root, or the `glpi/glpi` image), and its GenericObject plugin | Its release in `inc/define.php` or `src/autoload/constants.php`, see [Java web applications](#java-web-applications) | Yes: by release against NVD (`nvd:java-apps`, products `glpi-project:glpi` and `glpi-project:genericobject`), including CVE-2020-15175 and CVE-2026-52728 (known exploited). Other GLPI plugins, and GLPI 11's marketplace outside the install directory, are not read | NVD |
| PaperCut NG and PaperCut MF on a Linux server (the installation directory, usually `/home/papercut`) | Its release in `server/version.txt`, see [Java web applications](#java-web-applications) | Yes: by release against NVD (`nvd:java-apps`, products `papercut:papercut_ng` and `papercut:papercut_mf`), including CVE-2026-160619, CVE-2026-160616, CVE-2026-160618 and CVE-2026-94182 (known exploited). Records that apply only to Windows or macOS are not matched; PaperCut on Windows or macOS servers, site servers and print providers are not read | NVD |
| Dolibarr ERP/CRM on a deployed site (unpacked from its release archive into a web root, or the `dolibarr/dolibarr` image) | Its release in `htdocs/version.inc.php` or `htdocs/filefunc.inc.php`, see [Java web applications](#java-web-applications) | Yes: by release against NVD (`nvd:java-apps`, products `dolibarr:dolibarr_erp\/crm` and `dolibarr:dolibarr`) and Stackurity's [curated record](#advisories-osv-does-not-tie-to-a-package-yet) for CVE-2026-162901, which NVD has deferred. Whether Google login (or another module) is configured is not read; installs from the dolibarr.org `.deb` or `.rpm` (`/usr/share/dolibarr`) are reported as that package and not matched | NVD |
| mailcow's SOGo (the `ghcr.io/mailcow/sogo` image, or `mailcow/sogo` on Docker Hub, running on a host whose agent has Docker access) | The image's release tag (`5.12.14-2`), see [Vendor builds](#vendor-builds): mailcow builds SOGo and SOPE from source into the image, so no package in it names them | Yes: Stackurity's [curated record](#advisories-osv-does-not-tie-to-a-package-yet) for CVE-2026-160795 (known exploited), by tag with mailcow's `-N` revision. A tag that is not a release (`latest`, `nightly`, a digest alone) is `unsupported` (not read); images from a connected registry or a mirror, other mailcow images, and SOGo from Alinto's packages.sogo.nu repository are not matched | |
| Java web applications deployed in Tomcat or Jetty (an unpacked directory with `WEB-INF`, or a `.war` file), see [Java web applications](#java-web-applications) | The JARs in `WEB-INF/lib` through the [Java stack pack](packs.md); Apache Roller's release from its `roller-version.properties`; GeoServer's from its `gs-main` JAR | Libraries: OSV (Maven), with the Java pack; without it the JARs are an `unsupported` coverage gap. Apache Roller and GeoServer: by release against NVD (`nvd:java-apps`). Other applications: their libraries only | OSV (Maven); NVD |
| Packages from a vendor's own repository (MongoDB, Docker, Elastic, Grafana, PGDG, NodeSource, Redis, nginx.org, MariaDB, MySQL, HashiCorp, Kubernetes and others, see [below](#packages-from-vendor-repositories)) | dpkg, rpm | The curated [vendor builds](#vendor-builds) (nginx, Node.js, PostgreSQL, PHP, MongoDB, Redis, MariaDB, MySQL, Elasticsearch, Vault, Consul, Nomad, Terraform, Docker Engine, containerd and others): by upstream version against NVD; the Acronis Backup plugin for cPanel & WHM by build against Stackurity's curated records. Others: evaluation gap. Lifecycle with upstream dates | NVD; endoflife.date |

The same rules apply to container images scanned through the bundled Syft and to imported SBOMs: the purl's `distro` qualifier selects the source.

## Clusters and cloud

| Source | Inventory | Assessed | Notes |
|---|---|---|---|
| Kubernetes 1.25+ (kind, kubeadm, k3s, RKE2, EKS, GKE, AKS) through the in-cluster reporter or the `kubernetes` plugin | Workloads, the images they run (by digest), exposure, control plane, kubelet, container runtime and node OS versions | Images: as container images above. Versions: lifecycle only (endoflife.date `kubernetes`, `amazon-eks`, `google-kubernetes-engine`, `azure-kubernetes-service`, `containerd`, node OS) | Reporter: one Helm or `kubectl` command, read-only RBAC, outbound HTTPS only. Plugin: read-only RBAC in `deploy/kubernetes`; a kubeconfig with an embedded token or client certificate, a token, or the in-cluster service account; exec credential plugins are not supported. See [kubernetes.md](kubernetes.md) |
| AWS managed services through the `aws-managed` plugin | RDS, Aurora, ElastiCache, EKS, Lambda, OpenSearch engine and runtime versions | Lifecycle only | |
| Google Cloud managed services through the `gcp-managed` plugin | Cloud SQL, Memorystore (Redis, Memcached), GKE control plane and node pools, Cloud Run functions, Cloud Run (source deployments) and App Engine runtimes | Lifecycle only (`google-kubernetes-engine`, upstream engines and languages); Memorystore for Redis not assessed | Keyless through workload identity federation, or a service account key. See [install.md](install.md#google-cloud-managed-services) |
| Azure managed services through the `azure-managed` plugin | Azure Database for MySQL and PostgreSQL flexible servers, Azure Cache for Redis, AKS clusters and node pools, App Service and Functions runtime stacks | Lifecycle only (`azure-database-for-mysql`, `azure-database-for-postgresql`, `azure-kubernetes-service`, languages); Azure Cache for Redis not assessed | Through the Stackurity Entra app (no secret in your tenant), or a service principal with a client secret. See [install.md](install.md#azure-managed-services) |

## Application dependencies

| Ecosystem | Lockfiles read | Vulnerabilities | Latest releases |
|---|---|---|---|
| npm, yarn, pnpm | Yes | OSV | npm (0.1+) |
| Composer | Yes | OSV | Packagist (0.1+) |
| PyPI (Poetry, Pipenv, pinned requirements) | Yes | OSV | PyPI (0.2+) |
| Go modules | Yes | OSV | proxy.golang.org (0.2+) |
| RubyGems (Bundler) | Yes | OSV | rubygems.org (0.2+) |
| NuGet | Yes | OSV | nuget.org (0.2+) |
| Dart and Flutter (pub) | Yes | OSV | pub.dev (0.2+) |
| Maven, Gradle | Java stack pack | OSV | Maven Central (0.2+) |
| Cargo | Rust stack pack | OSV | crates.io (0.2+) |
| Swift Package Manager (`Package.resolved` v1-v3) | Swift stack pack | OSV (SwiftURL: GitHub's Swift advisories, a few dozen packages, mostly SwiftNIO, Vapor and server libraries). Packages pinned to a branch or commit, and registry packages without their source URL: not checked | No: SwiftPM has no central registry |
| CocoaPods (`Podfile.lock`) | Swift stack pack | No: OSV publishes no CocoaPods advisories. Pods are inventoried and shown as unsupported | No |
| Elixir and Erlang (`mix.lock`) | Hex stack pack | OSV (Hex: GitHub and the Erlang Ecosystem Foundation, the best-covered of these three). Git dependencies and private organisations' packages: not checked | hex.pm |
| Conan (`conan.lock`, Conan 1 and 2) | C and C++ stack pack | No: OSV has no ConanCenter data. Inventory only | No |
| vcpkg (`vcpkg.json`, installed ports' `vcpkg.spdx.json`) | C and C++ stack pack (`vcpkg.json` exact only for ports pinned under `overrides`) | No: no public advisory source covers vcpkg ports. Inventory only | No |

On a deployed application the agent also reads front-end libraries that no package manager installed: CDN addresses in templates and the version banner of copied `.js` and `.css` files, for 28 widely used libraries (jQuery, Bootstrap, AngularJS, TinyMCE, CKEditor 4 and others). They are matched as npm packages; see [Applications deployed on the host](install.md#applications-deployed-on-the-host). Repository scans (server-side, GitHub App, GitLab and `stackurity scan` in CI) read the same libraries in the repository's files, so a PHP or static site with no manifest reports the `js/jquery-3.6.0.min.js` it ships. They skip `node_modules`, Composer's `vendor`, documentation, examples and tests, and in CI the files git ignores. A copy a lockfile also lists, at the same version, is reported once, from the lockfile. They also report Adminer's single-file release committed as a `.php` file under any name (`public/db.php`), read from its header as on a deployed application, so its critical pre-login flaw is found before the file is deployed.

## SBOM and VEX formats

| Format | Import | Export |
|---|---|---|
| CycloneDX JSON (1.2 to 1.6) | Yes, including VEX embedded in the BOM | 1.6 (inventory) |
| SPDX JSON 2.x | Yes | No |
| OpenVEX | v0.2.0, and the older v0.0.1 shape | v0.2.0 |
| CycloneDX VEX | 1.4 to 1.6, standalone or embedded; BOM-Link references | 1.6 |
| In-toto attestations of OpenVEX or CycloneDX (DSSE envelope, Sigstore bundle) | Yes; key-based signatures verified, keyless ones shown as unverified | No |
| CSAF (VEX profile) | No | No |

How VEX products are matched to assets and components, and when a statement is not applied because the match is ambiguous, is in [vex.md](vex.md#matching).

## Remediation (Pro)

| Target | Manager | Rollback |
|---|---|---|
| Debian, Ubuntu | apt | Best effort |
| RHEL, CentOS and Oracle Linux 8 or later, Rocky, AlmaLinux, Fedora, Amazon Linux 2023 | dnf | Best effort |
| Amazon Linux 2, RHEL, CentOS and Oracle Linux 7 | yum | Best effort |
| SLES, SLES for SAP, SLED, openSUSE Leap | zypper | Best effort |
| Alpine | apk | Manual |
| openSUSE Tumbleweed, Amazon Linux 1, other rpm systems | Not supported: findings and fix plans only | |
| npm, Composer repositories | Renovate pull requests | Revert the pull request |

## Kernels

A host keeps several kernels installed, and each kernel version is several
packages built from one source package (on Ubuntu: `linux-image-<v>`,
`linux-modules-<v>`, `linux-modules-extra-<v>`, `linux-headers-<v>`,
`linux-headers-<v>-generic`, `linux-tools-<v>`). Every kernel advisory
applies to all of them alike, so they are reported per kernel version:

| Package | Findings |
|---|---|
| Kernel code of one version: Debian and Ubuntu `linux-image-*`, `linux-modules-*`, `linux-tools-<version>` and other packages named with the kernel ABI; RPM `kernel`, `kernel-core`, `kernel-modules*` and flavours (`kernel-rt-*`, `kernel-debug-*`, `kernel-64k-*`, `kernel-uek*`, SUSE `kernel-default*`) | One finding per CVE per installed kernel version, on the package that boots (`linux-image-*`, `kernel-core`, `kernel`, `kernel-default`). The other packages of that version are listed in the finding's evidence (`kernel_packages`) and their inventory rows say "its findings are reported once, on ...". Matching is unchanged: findings from every package are merged, a free fix wins over a paid-channel one and the highest fixed version is kept |
| No running code: `linux-headers-*` (and `linux-<flavour>-headers-*`), `linux-libc-dev`, `linux-tools-common`, `linux-source*`, `linux-doc`; RPM `kernel-headers`, `kernel-devel`, `kernel-*-devel`, `kernel-macros`, `kernel-source`, `kernel-doc`, `kernel-syms` | None. They are checked (coverage `evaluated`) with the reason "kernel headers or build files, not running code" |
| `kernel-tools`, `kernel-tools-libs`, `kernel-firmware`, `linux-firmware`, metapackages (`linux-image-generic`) | Matched like any package: userspace code, firmware or a different source |

A kernel version that is installed but not the one running (from the agent's
`kernel_running`) keeps its single finding per CVE, marked
`not_running_kernel`: the risk engine scores it down to P4, it is never SOS,
and the action plan puts it under **Remove old kernels**
(`sudo apt autoremove --purge`, `dnf remove --oldinstallonly`, `zypper
purge-kernels`). When the running kernel is unknown, every kernel version is
treated as running. On the first pilot's Ubuntu 20.04 host this turned the
same CVE from five findings per kernel version (headers, flavour headers,
modules, plus `linux-libc-dev` and `linux-tools-common` for the newest) into
one; the fixture in `internal/intel/pilot_test.go` goes from 510 findings and
100 P1 to 150 and 20. Alpine installs one kernel package at a time and is
matched as before.

## Lifecycle of distribution packages

End-of-life dates from endoflife.date are the upstream project's: nginx 1.18
ended in 2021, PHP 8.1 on 2025-12-31, MySQL 8.0 on 2026-04-30. A
distribution that ships one of those versions keeps patching its own package
for as long as the distribution release is supported (Ubuntu 22.04 to
2027, RHEL 9 to 2032), so an upstream end-of-life finding on it would be a
false positive. For a runtime or server matched to an endoflife.date
product:

| Installed as | End-of-life finding |
|---|---|
| Outside the package manager (nvm's Node.js, a downloaded binary, a language package) | Upstream dates, as before |
| A distribution package (deb, rpm or apk with a `distro` qualifier) on a supported distribution release | None. The inventory row records "nginx 1.18 is end of life upstream since 2021-04-20; this is Ubuntu 22.04's own package, and Ubuntu 22.04 provides security updates until 2027-06-30", shown on the component and asset pages (`lifecycle_note`) |
| A distribution package on a release that is itself end of life (Ubuntu 20.04 after 2025-05-31) | None of its own: the operating system's end-of-life finding says its packages no longer get free fixes, and the action plan's release upgrade lists them. If the asset has no operating system row (some SBOMs), the package finding stays |
| A distribution package whose release is not in the lifecycle data, or without a `distro` qualifier | Upstream dates: the distribution's support cannot be confirmed |
| A build from another repository: a package name only a vendor ships (`mongodb-org-server`, `docker-ce`, `elasticsearch`, `grafana`, ...) or a version that shows the repository: Ondřej Surý's PHP (`deb.sury.org`), nginx.org (`1.24.0-1~jammy`), Docker (`~ubuntu.24.04~noble`), Redis (`-1rl1~noble1`), MariaDB (`+maria~`), NodeSource, PGDG, Remi (`.remi`), nginx.org rpm (`.ngx`), MySQL's APT repository (`-1ubuntu22.04`; Ubuntu's own `snapd`, `2.77.1+ubuntu24.04`, is not one) | Upstream dates: the distribution does not maintain it. The inventory row's note names the repository |
| .NET (`dotnet-runtime-X.Y`) from Red Hat, from Microsoft's repository (packages.microsoft.com, the only source on Debian) or from Ubuntu's .NET backports PPA (`~ppa`) | Upstream dates: Red Hat's .NET life cycle is Microsoft's, and Microsoft's and the PPA's packages end with the release. Ubuntu's own archive packages (`-0ubuntu1~22.04.1`) follow the Ubuntu row above, since Canonical supports them for the Ubuntu release's lifetime |

The distribution's date is the endoflife.date end of its standard security
support (`eol`), the same date the operating system's own finding uses; paid
extensions (Ubuntu Pro, SUSE LTSS, RHEL ELS) do not count. Limits: the agent
does not record which repository a package came from, so a third-party build
whose name and version look like the distribution's own is treated as the
distribution's (Team RabbitMQ's `rabbitmq-server` `4.0.2-1`, Microsoft's
`dotnet-runtime-8.0` `8.0.3-1`, InfluxDB 1.x, Redis's rpm); Ubuntu's security support covers the `main` repository, and
`universe` packages get security fixes only through Ubuntu Pro, which the
package data does not distinguish; RHEL Application Streams modules can
retire before the release does. Vulnerability matching is unaffected:
fixes that only a paid channel publishes are still reported.

## What Stackurity cannot check

### Lifecycle mappings

End-of-life dates come from endoflife.date. A component gets them when its
package URL maps to an endoflife.date product, in this order:

1. An entry of Stackurity's lifecycle overlay marked `override` (none today).
2. endoflife.date's own package identifiers.
3. The same package name in another namespace of a family: `pkg:rpm/` RHEL,
   its rebuilds and Syft's name for it (`redhat`, `rhel`, `centos`, `rocky`,
   `almalinux`, `ol`), and `pkg:deb/` `debian` and `ubuntu`. endoflife.date
   lists `pkg:rpm/redhat/nginx`, so `pkg:rpm/rocky/nginx` and agent-reported
   RHEL packages (`pkg:rpm/rhel/...`) matched nothing before. Amazon Linux and
   Fedora are not in a family: their package names differ. `dotnet-sdk-*` is
   left out, so .NET keeps one finding per release from `dotnet-runtime-X.Y`.
4. The rest of the overlay
   ([`internal/intel/eoloverlay/lifecycle_overlay.json`](../internal/intel/eoloverlay/lifecycle_overlay.json)),
   a versioned data file embedded in the binary. Each entry names the index
   it was checked against. It adds:

| Product | Package URLs |
|---|---|
| Electron | `pkg:npm/electron` (endoflife.date tracks it with no identifier) |
| MongoDB | `mongodb-org-server` deb and rpm (MongoDB's repository; endoflife.date lists `pkg:deb/*/mongodb`) |
| Redis | `redis-server` deb (endoflife.date lists only the `redis` metapackage) |
| Docker Engine, containerd | `docker-ce` deb and rpm, `docker.io`, `containerd.io`, `containerd` |
| PostgreSQL | `postgresql-<major>` deb, PGDG's `postgresql<major>-server` rpm (the release line is read from the name) |
| Node.js | `nodejs` deb (NodeSource and the distributions) |
| Elasticsearch, Kibana, Logstash, OpenSearch, Grafana | Their own repositories' deb and rpm packages |
| InfluxDB, Telegraf | `influxdb`, `influxdb2`, `influxdb3-core`, `influxdb3-enterprise`, `telegraf` deb |
| MySQL, MariaDB | `mysql-community-server` deb and rpm, `mariadb-server` deb |
| Apache HTTP Server, Tomcat | `apache2` deb; `tomcat9`, `tomcat10`, `tomcat11` deb and `org.apache.tomcat.embed:tomcat-embed-core` (Spring Boot) |
| RabbitMQ, Kubernetes, GitLab, Jenkins, SQL Server | `rabbitmq-server` deb; `kubelet` deb and rpm; `gitlab-ce` and `jenkins` deb and rpm; `mssql-server` deb |
| Eclipse Temurin, Amazon Corretto, Go | `temurin-<v>-jdk`/`-jre`; `java-<v>-amazon-corretto-jdk`; `golang-<v>-go` (release line from the name) |
| HashiCorp Vault, Consul, Terraform, Nomad | Their deb packages from HashiCorp's repository; the distributions' own `consul` (Debian 10-11, Ubuntu 18.04-23.10) and `nomad` (Ubuntu 18.04-21.04), versioned `+dfsg`, stay distribution packages |
| OpenSSL, Exim, Postfix, Dovecot, Prometheus, Erlang, Podman | Distribution packages (`openssl`, `exim4-base`, `postfix`, `dovecot-core`, `prometheus`, `erlang-base`, `podman`); on a supported release they get the upstream note, not a finding |
| Symfony, CakePHP, Twig, Craft CMS, Shopware | `symfony/http-kernel`, `cakephp/cakephp`, `twig/twig`, `craftcms/cms`, `shopware/core` (Composer) |
| Kotlin, Quarkus, Apache Kafka, Apache Lucene, Liquibase | `kotlin-stdlib`, `quarkus-core`, `kafka_2.13`/`kafka_2.12` (the broker), `lucene-core`, `liquibase-core` (Maven) |

Products Stackurity's own collectors report outside a package manager are
`pkg:generic/<product>`, named by their endoflife.date product, and match it
by name: runtimes (`pkg:generic/nodejs`, `php`, `python`), operating systems,
managed services and WordPress core (`pkg:generic/wordpress@6.8.1`, read from
a site's `wp-includes/version.php`). Apache Roller (`pkg:generic/apache-roller`)
and GeoServer (`pkg:generic/geoserver`) have no endoflife.date product and are matched against NVD instead (see
[Java web applications](#java-web-applications)). WordPress's release lines are its
major.minor branches: `6.9-RC1` and `6.8.1` are lines 6.9 and 6.8, and a
development build of a line endoflife.date does not list yet
(`7.2-alpha-61234-src`) is counted in the coverage-gap report instead.

A Debian or RPM epoch is ignored when the release line is read
(`5:27.3.1-1~ubuntu.24.04~noble` is Docker 27). An end-of-life finding mapped
by the overlay says so in its evidence (`mapping`: `overlay` or
`namespace_family`, with `overlay_version`).

Not covered: products endoflife.date does not track (NestJS, Flask, FastAPI,
CodeIgniter, Varnish; the overlay lists them so the coverage-gap report counts
them, and no dates are invented for them), release lines endoflife.date does
not list (Elasticsearch 8.15, for example), packages whose names were not
checked against a vendor's index (MongoDB Enterprise, `gitlab-ee`, PGDG and
RHEL `postgresql-server`, HashiCorp rpm packages), and Amazon Corretto 8
installed as `java-1.8.0-amazon-corretto-jdk` is read as line 8.

### Ubuntu notices not yet in OSV

Ubuntu's data comes from OSV (`osv:Ubuntu`): one record per CVE (`UBUNTU-CVE-…`) and one per Ubuntu Security Notice (`USN-…`). Both can lag ubuntu.com. A per-CVE record can say "all versions, no fix" for days after the notice that fixed the CVE, and a notice can take days to reach OSV at all (USN-9182-1, published on 20 November 2026, was in neither OSV nor Canonical's OSV export three days later).

- When a USN in the same free channel, for the same release and source package, names the CVE record and lists a fix, the matcher uses that fix instead of "no fix": the finding closes if it is installed, and otherwise shows the USN's fixed version and cites the USN.
- The feed `notices:Ubuntu` (created when an Ubuntu host or image is in inventory) reads ubuntu.com's list of notices every 3 hours, newest first, and stores the notices OSV does not have yet, in the same form. Only the free channels are read: each release's source packages, for LTS and interim releases. Ubuntu Pro (ESM) and FIPS fixes are not, as the matcher never takes a fix from them in place of "no fix".
- These records are a fix source only. They never open a finding of their own, so a notice read from ubuntu.com can only supply the fixed version of a CVE an OSV record already reports. The explanation says so: "the fixed version comes from USN-9182-1 (Ubuntu's notice on ubuntu.com, not yet in OSV)", and the evidence has `match.fix_from_source: ubuntu.com`.
- When OSV delivers the notice, its record replaces this feed's copy (the feed never writes over a record another feed stored), and the finding keeps one entry per CVE.
- If ubuntu.com cannot be reached, matching is as it would be without the feed, and Platform health shows a warning (not a critical problem). See [Network](network.md#intelligence-feeds) for what is requested.

### Advisories OSV does not tie to a package yet

A new CVE often reaches OSV as a record that names only a Git commit range, with no npm, PyPI or Composer package, and a project's own GitHub advisory reaches OSV only after GitHub reviews it. Until then nothing matches it, even when the vulnerability is being exploited and the package is in inventory. For those that matter (exploited, or critical in a package Stackurity inventories), Stackurity ships its own records: [`internal/intel/curated/advisories.json`](../internal/intel/curated/advisories.json), embedded in the binary, in OSV's format.

- Each record's id is `STACKURITY-` followed by the upstream id (`STACKURITY-CVE-2026-61500`), and its aliases are the upstream ids, so the finding is filed under the CVE, shows as known exploited when CISA lists it, and is the same finding as the upstream record's once that arrives.
- The OSV feed of the record's ecosystem (`osv:npm`, `osv:PyPI`, `osv:Packagist`) stores it on every sync, after OSV's own records. No request is made for it. An unchanged record is not written again.
- Each record cites its sources (the vendor's advisory or release, CISA) in its references, and the explanation of a finding links them.
- A curated copy of a malicious-package record (`STACKURITY-MAL-…`) lists the malicious versions, has no fixed release and is rated `critical` like OSV's `MAL-` records.
- When the upstream record names the package, the curated one is withdrawn (it gets a `withdrawn` time) rather than deleted, so it stops matching on every server.
- A [Java web application](#java-web-applications) of the curated catalogue is matched against NVD, which often has no record of a new CVE for days. Its curated records name the product's own ecosystem (`Java web applications:apache-roller`) and are stored by the `nvd:java-apps` feed, after NVD's records, for products deployed somewhere. They do not count as a read of NVD: a product whose NVD records were never read completely stays not evaluated.
- A [vendor build](#vendor-builds) (NodeSource's Node.js, PHP from Ondřej Surý's or Remi's repository) or a runtime found outside a package manager (the `node` or `php` binary of an official image) is matched against NVD, which reads nothing until it has analysed a CVE and named the product's versions. Its curated records name the product's own ecosystem (`Vendor builds:nodejs`, `Vendor builds:php`) and are stored by the `nvd:vendor-builds` feed, after NVD's records, for products installed somewhere. They do not count as a read of NVD, and a distribution's own build of the product is still matched by that distribution's advisories, not by these records.
- A [Windows program](#windows-programs) of the curated catalogue is matched against its own source (NVD, Mozilla). Its curated records name the program's own ecosystem (`Windows programs:teamviewer`) and are stored by the `programs:Windows` feed, after the source's records, for programs installed on some Windows host. A program whose catalogue source is `curated` (TeamViewer) is matched against these records alone, and its rows say so.
- Records today: Rejetto HFS CVE-2026-61500 (npm `hfs` 3.0.0 to 3.2.0, known exploited), TYPO3 CVE-2026-125160 (Composer `typo3/cms-form`, TYPO3-CORE-SA-2026-029, known exploited), MONAI Label GHSA-gfjg-c3x6-24gw and GHSA-xhxp-5f3g-gxxx (PyPI `monailabel` up to 0.8.7), Apache Roller CVE-2026-134176 (unauthenticated code execution, Roller 6.1.6 and 6.1.7, critical), Django CVE-2026-132092 (PyPI `django` 5.2 before 5.2.20, 6.0 before 6.0.11 and 6.1 before 6.1.4, critical; the older, unsupported series Django did not evaluate are not matched), PraisonAI CVE-2026-145055 (PyPI `praisonai` before 4.8.0, `praisonaiagents` before 1.8.0, the `praisonai-*` tool packages before 0.2.0 and npm `praisonai` before 1.8.0, critical), OpenMage GHSA-qjwx-wccq-qmj5 (Composer `openmage/magento-lts` up to 20.18.5, 20.19.0 to 20.19.3 and 21.0.0-beta1 to beta6; no CVE, exploited against one store), LiteLLM CVE-2026-145672 (PyPI `litellm` before 1.103.10, 1.104.x before 1.104.8, 1.105.x before 1.105.6 and 1.106.x before 1.106.5, critical; only proxies with an Enterprise licence are exploitable, which Stackurity cannot see, so every affected release is reported), pnpm CVE-2026-145650 (npm `pnpm` 12.0.0 to before 12.10.0, critical; found where pnpm is installed with npm or named in an npm lock file, not when it comes from Corepack or a standalone binary), SPIP CVE-2026-77647 and CVE-2026-77806 (Composer `spip/spip` and `spip/ecrire` before 4.4.20 and before 4.4.21, unauthenticated code execution, exploited, critical), TeamViewer CVE-2026-125690 (Windows program `teamviewer` before 15.84.7, and on the legacy lines before 15.64.12, 14.7.48883 and 13.2.36233, unauthenticated remote code execution, critical), Vite CVE-2026-140097 (npm `vite` 4.0.0 to 6.4.5, 7.x before 7.3.8, 8.0 and 8.1 before 8.1.7, 8.2.x before 8.2.5 and 8.3.x before 8.3.7, and `vite-plus` before 1.5.1; dev server code execution, known exploited; only dev servers exposed to the network are at risk, which Stackurity cannot see, so every affected release is reported), OmniRoute CVE-2026-149132 (npm `omniroute` before 3.8.52, command injection through the ACP version probe that bypasses the CVE-2026-88062 fix, critical), Keycloak CVE-2026-127227 (Maven `org.keycloak:keycloak-services` before 26.8.3, which container image scans find in `/opt/keycloak/lib/lib/main`; account takeover through the identity broker login flow, critical; only realms with identity brokering are at risk, which Stackurity cannot see, so every affected release is reported, and fixed Red Hat builds are reported too), Apache Pinot CVE-2026-138352 (Maven `org.apache.pinot:pinot-protobuf` 1.2.0 to 1.6.0, Server code execution through an untrusted Protobuf codegen decoder JAR, critical; found where a container image scan reads the pinot-protobuf JAR; Pinot installed straight on a server is not read), @remix-run/data-table CVE-2026-154719 (npm `@remix-run/data-table` before 1.1.0, unauthenticated SQL injection through the `sql` tagged-template helper, critical; only applications that pass request data to `sql` or `db.exec()` are exploitable, which Stackurity cannot see, so every affected release is reported), Nu Html Checker GHSA-h42g-x9f9-rgvr (npm `vnu-jar` and Maven `nu.validator:validator` before 26.12.22, unauthenticated code execution in the checker service, exploited, critical; withdrawn on 30 December 2026 because OSV's record now names both packages under CVE-2026-161211, known exploited since 29 December; only checkers run as a web service are at risk, which Stackurity cannot see, so every affected release is reported; the standalone `vnu.jar`, `vnu.war` and the official Docker image carry no Maven metadata naming the checker and are not identified), pyxcp MAL-2026-22224 (PyPI `pyxcp` 0.31.1 and 0.31.2, malicious releases that download and run a Linux binary on import; OSV's record lists only 0.31.1), Proxmox VE spiceterm CVE-2026-157312, CVE-2026-157311 and CVE-2026-157313 and vncterm CVE-2026-157310 and CVE-2026-157866 (Debian packages `spiceterm` before 3.4.3 and `vncterm` before 1.9.3 from Proxmox's own repository, PSA-2026-00144-1; the worst lets a container console user run code as root on the host, critical; Debian's advisories do not cover Proxmox's packages, so the records name the Debian release (`Debian:13`) and are stored by the `osv:Debian` feed; Proxmox VE 8 and 7 hosts (Debian 12 and 11) had no fixed build on 27 December 2026 and are reported with no fixed version), Adminer GHSA-ppcf-545x-q33p (Composer `vrana/adminer` before 6.3.4, unauthenticated code execution through the login page with PDO PostgreSQL, critical; no CVE) and GHSA-g58q-jvwr-x3pg (`vrana/adminer` 4.8.1 to before 6.3.4, SQL from a table row run when a dump is imported, high), HestiaCP CVE-2026-160185 and CVE-2026-160184 (Debian package `hestia` before 1.10.6 from HestiaCP's own repository on Debian 11, 12 and 13 and Ubuntu 22.04 and 24.04; a panel user runs commands as root, critical and high, public proofs of concept; the distributions' advisories do not cover the package, so the records name the release (`Debian:12`, `Ubuntu:24.04:LTS`) and are stored by the `osv:Debian` and `osv:Ubuntu` feeds; HestiaCP's Ubuntu 20.04 repository stops at 1.9.11, so those servers are reported with no fixed version) and Apache ActiveMQ Classic CVE-2026-149118 (Maven `org.apache.activemq:activemq-broker`, `activemq-http`, `activemq-all` and `activemq-osgi` from 5.14.0 before 5.19.13 and from 6.0.0 before 6.4.1, unauthenticated code execution through an enabled WebSocket connector, critical; whether that connector is on is not read, so every affected release is reported; found where a container image scan or a lock file names the JAR, not in a broker installed straight on a server from Apache's tarball), LiteLLM GHSA-pr9m-xfj5-j534, GHSA-6g5v-v6mm-qqfv, GHSA-w3rf-r5cc-8jcg, GHSA-9wxp-g93x-vmcv and GHSA-p8hg-wgxh-3m7x (PyPI `litellm`; the first before 1.108.21 and from 1.109.0 before 1.111.1, the other four before 1.108.33, 1.112.9, 1.113.7 and 1.114.1 on their lines; proxy takeover, credential theft, spend forgery and SSRF through MCP OAuth discovery, two critical and three high; no CVE, only in LiteLLM's repository; enterprise images from LiteLLM's private registry carry the fixes under a lower version and are reported too) and sshpiper CVE-2026-160651 (Go module `github.com/tg123/sshpiper` before 1.6.4, GHSA-37w2-qqmw-fjcw; its kubernetes and yaml plugins accept any password for a pipe with stored upstream credentials and no downstream authentication, critical; found in Go binaries of container images and in go.mod files, not in a sshpiperd installed straight on a server, and every affected release is reported because the plugin configuration is not read) and Livewire GHSA-cj62-77f8-5j8p (Composer `livewire/livewire` 4.3.2 to before 4.4.14, unauthenticated code execution through any component that uses `WithPagination`, critical; no CVE, only in Livewire's repository; which components use the trait is not read, so every affected release is reported) and Dolibarr ERP/CRM CVE-2026-162901 (Java web application `dolibarr` 18.0.0 to before 24.0.5, GHSA-cg89-42h7-9c3p; an unauthenticated visitor logs in as the administrator through Google login, CVSS 4.0 9.2; NVD has deferred the CVE, so it will get no CPE range; whether Google login is configured is not read, so every affected release is reported) and SOGo CVE-2026-160795 in mailcow's sogo image (vendor build `mailcow-sogo`, image tags before `5.12.14-2`, GHSA-q32f-prv7-wr9v; unauthenticated file read through SOPE, exploited according to Alinto and mailcow, which exposes mailcow's Dovecot master credential; see [Vendor builds](#vendor-builds)).

### Packages from vendor repositories

Debian, Ubuntu and RHEL-family advisories describe the distribution's own
builds. A package from a vendor's repository either has no record there
(`mongodb-org-server`, `docker-ce`) or carries a different version from the
distribution's build, so matching it against them showed it as clean. Such a
package (recognised as in the lifecycle table above: a vendor-only name or a
version that shows the repository) is now coverage `unsupported`, with the
reason "built by <repository>, not by the distribution", and its end of life
uses upstream dates. This includes builds from Ondřej Surý's PHP, nginx.org,
NodeSource, PGDG, Remi and MySQL's repository, which were matched against the
distribution's advisories before.

### Vendor builds

Vendor repositories ship the upstream release itself: nginx `1.26.2-1~jammy`
from nginx.org is nginx 1.26.2. So the vendor builds of the curated vendor
build catalogue (`internal/vendorbuilds/catalogue.json`) are matched by that
upstream version against the upstream product's NVD records (feed
`nvd:vendor-builds`, read only for the products installed somewhere):

| Product | Packages | NVD products |
|---|---|---|
| nginx (nginx.org) | `nginx` (deb, rpm, and apk in Alpine images) | `f5:nginx_open_source`, `f5:nginx` (with `open_source`), `nginx:nginx` |
| Node.js (NodeSource) | `nodejs` | `nodejs:node.js` (with `lts`) |
| PostgreSQL (PGDG) | `postgresql-<major>`, `postgresql-client-<major>`, `postgresql<major>-server` | `postgresql:postgresql`, per major line |
| PHP (Ondřej Surý, Remi) | `php<line>-common`, `-cli`, `-fpm`, the extensions built from PHP's source, `libapache2-mod-php<line>`, `php-common`, `php<NN>-php-common` | `php:php`, per minor line |
| MongoDB | `mongodb-org-server`, `mongodb-org-mongos` | `mongodb:mongodb` |
| Redis (packages.redis.io) | `redis-server`, `redis-tools` | `redis:redis` |
| MariaDB (dlm.mariadb.com) | `mariadb-server`, `mariadb-client`, `mariadb-common` and their `-core` packages | `mariadb:mariadb` |
| MySQL (repo.mysql.com) | `mysql-community-server`, `mysql-server`, `mysql-community-client`, `mysql-client` | `oracle:mysql_server`, `oracle:mysql` |
| Elasticsearch | `elasticsearch` | `elastic:elasticsearch` |
| HashiCorp Vault, Consul, Nomad, Terraform | `vault`, `consul`, `nomad`, `terraform` | `hashicorp:<product>` |
| Docker Engine (download.docker.com) | `docker-ce`, `docker-ce-cli`, `docker-ce-rootless-extras` | `docker:engine` (29 and later), `mobyproject:moby` (up to 28), `docker:docker` (with `community`) |
| containerd (download.docker.com) | `containerd.io` | `linuxfoundation:containerd` |
| Puppet agent (apt.puppet.com, yum.puppet.com) | `puppet-agent` | `puppet:puppet` (Puppet Server runs this code) |
| Plex Media Server (repo.plex.tv; also the plexinc/pms-docker and linuxserver/plex images) | `plexmediaserver` | `plex:media_server` |
| ONLYOFFICE Workspace, Community Server (download.onlyoffice.com; also the onlyoffice/communityserver image) | `onlyoffice-communityserver` | `onlyoffice:onlyoffice` (sw_edition `community_server`) |
| Grafana (apt.grafana.com, rpm.grafana.com) | `grafana`, `grafana-enterprise` | `grafana:grafana` (not the `enterprise` sw_edition); security builds (`12.0.0-01`, upstream `12.0.0+security-01`) stay `unsupported` |
| Acronis Backup plugin for cPanel & WHM (dl.acronis.com/u/ci/cpanel) | `acronis-backup-cpanel` | None: Stackurity's curated records of the plugin's 2026 CVEs, by build (below) |
| mailcow's SOGo image (SOGo and SOPE built from source) | None: the image reference `ghcr.io/mailcow/sogo` or `mailcow/sogo` (below) | None: Stackurity's curated record of CVE-2026-160795, by image tag (below) |

- A product installed as several packages at one version (`php8.3-common` and
  `php8.3-fpm`) is reported once, on its first listed package; the others'
  rows say so.
- Only configurations NVD records for Linux, a Linux distribution or any
  platform are applied; Windows-only ones (244 of PHP's) are not. Editions
  the catalogue does not read (NGINX Plus, Vault, Consul and Nomad
  Enterprise's `+ent` versions, MongoDB Enterprise, Docker Enterprise) and pre-releases
  (`~rc1`) stay `unsupported`.
- Upgrade advice names the upstream release to install from the vendor's
  repository (basis `vendor_upstream_fixed`), and the action plan has one
  "Update nginx to 1.26.3" per host and line.
- The distribution's own builds of the same names are unchanged: their
  distribution advisories apply.
- The Acronis Backup plugin for cPanel & WHM is matched by its build number
  (rpm `1.9.3-1040.el7` and deb `1.9.3.1040` are build 1040), because Acronis
  numbers builds in one sequence across release lines and bounds each fix by
  build: the Current channel's 1.9.4 build 1022 is older than the 1.9.3 HF5
  fix, build 1039. NVD records the plugin by release and hotfix, which cannot
  be compared with a build, so its records are not read; Stackurity's curated
  records cover CVE-2026-87886, CVE-2026-87887, the six December 2026 CVEs
  fixed in build 1039 (CVE-2026-152070 and CVE-2026-152079 are in CISA's KEV
  catalogue) and CVE-2026-155513, which is fixed only in build 1040. Older
  CVEs, fixed before build 978, are not matched. No distribution ships a
  package of that name, so every installed one is read as Acronis's build.
- mailcow's SOGo is told from the reference of its image, as mailcow builds
  SOGo and SOPE from source into `ghcr.io/mailcow/sogo` (older releases:
  `mailcow/sogo` on Docker Hub) and no package in the image names them. The
  agent's Docker access (`--docker`) reads the image's tags and digests and
  the references its running containers were created from, and reports
  `pkg:generic/mailcow-sogo` at the release tag, with mailcow's `-N`
  revision kept for comparison: `5.12.14-1` (mailcow 2026-12a) is older than
  `5.12.14-2` (2026-12b, with the patched SOPE), which is older than
  `5.12.15-1` (2026-12c). It is matched against Stackurity's curated record
  of CVE-2026-160795 (fixed in `5.12.14-2`); the fix is `./update.sh`, and a
  new `DOVECOT_MASTER_PASS` if it was set by hand in `mailcow.conf`. A tag
  that is not a release (`latest`, `nightly`, the older Docker Hub numbering
  `1.x`) or an image pulled by digest alone is reported `unsupported` with
  the reason that its release was not read, never as clean; a container's
  tag the image no longer carries is not used. The repository must be
  exactly one of the two (`ghcr.io/evil/sogo`, `mailcow/sogo-fake` and a
  mirror such as `registry.example.com/mailcow/sogo` are not matched), and
  other mailcow images (dovecot, postfix, nginx) are not listed. Images
  scanned from a connected registry are not matched this way yet. SOGo from
  Alinto's packages.sogo.nu repository is not assessed by this record; a
  distribution's `sope` package is matched by that distribution's own
  record (Debian's).

#### nginx.org's packages in Alpine images

The official nginx Alpine images (`nginx:*-alpine`) install nginx from
nginx.org's own apk repository, not Alpine's. Its versions look like
Alpine's (`1.27.5-r1`), but Alpine's advisories describe Alpine's builds:
Alpine 3.21's nginx is fixed in `1.26.3-r4`, so nginx.org's 1.27.5 would
compare as fixed, and an end-of-life Alpine release has no entries at all.

Alpine's own packages record the aports commit they were built from (`c:` in
`/lib/apk/db/installed`); nginx.org's leave it empty. The agent and image
scans record it as the evidence `build_commit` (`none` when empty) with the
`maintainer`. An apk with `build_commit` `none` is another repository's build
("built by NGINX Packaging's repository"): nginx is matched like nginx.org's
deb and rpm packages, by its upstream version against NVD, and any other such
apk stays `unsupported` with the reason, as for deb and rpm. Agents and image
scans older than 0.20.37 do not record it, so their apk rows are matched as
Alpine's builds until the agent is updated.

#### nginx outside a package manager

An nginx binary no package owns is the upstream release it reports, so it is
matched by that release against the same NVD records as nginx.org's packages
(feed `nvd:vendor-builds`; NVD lists nginx Open Source's records from 2026 on
under `f5:nginx_open_source`):

- On a host the agent runs `nginx -v` on binaries in `/usr/local/nginx/sbin`
  (where nginx's own build installs), `/usr/local/sbin`, `/usr/sbin`, `/opt/*/bin`
  and the other runtime directories. In a container image nothing is run: the
  version is read from the `nginx version: nginx/1.27.3` line compiled into
  the binary, which is how the nginx an ingress controller's image builds from
  source is found. Homebrew's nginx is the upstream release too.
- The agent reports the edition in the evidence `edition`. Only `open-source`
  is matched: NGINX Plus (`nginx/1.27.4 (nginx-plus-r34)`), OpenResty, Tengine
  and Angie have releases and advisories of their own and stay `unsupported`
  with the reason. An agent older than this release does not report the
  edition, so its nginx stays `unsupported` with "upgrade the agent".
- A build with fixes patched in by hand still matches the release it reports.
- The action plan says "Update nginx to 1.31.9" and how such a binary is
  replaced; restart nginx afterwards, since a reload keeps the old binary.

#### Node.js outside a package manager

A Node.js no package owns is the upstream release it reports, so it is matched
by that release against the same NVD records as NodeSource's packages
(`nodejs:node.js`, feed `nvd:vendor-builds`):

- The official `node` container images install nodejs.org's release in
  `/usr/local`, and they are the base of most Node.js containers. Nothing in an
  image is run: the version is read from the installed
  `include/node/node_version.h`, or else the image's `NODE_VERSION`. On a host
  the agent runs `node --version` on binaries in `/usr/local/bin`, `/opt/*/bin`,
  nvm's directories and the other runtime directories. Homebrew's Node.js is
  the upstream release too.
- Node.js has no separately released editions, so no edition is asked and an
  agent of any version is matched.
- The action plan says "Update Node.js to 22.23.4" and how such a Node.js is
  replaced: a newer `node` image tag, the nodejs.org release, `nvm install` or
  `brew upgrade node`; restart the Node.js processes afterwards.
- The Node.js that macOS's nodejs.org installer and nvm put on a Mac keeps
  lifecycle only.

#### PHP outside a package manager

A PHP no package owns is the upstream release it reports, so it is matched by
that release against PHP's NVD records (`php:php`, feed `nvd:vendor-builds`),
like Ondřej Surý's and Remi's packages:

- The official `php` container images build PHP from php.net's source into
  `/usr/local`. Nothing in an image is run: the version is read from the
  installed `include/php/main/php_version.h`, or else the image's
  `PHP_VERSION`. On a host the agent runs `php --version` on binaries in
  `/usr/local/bin`, `/opt/*/bin` and the other runtime directories. Homebrew's
  PHP is the upstream release too.
- PHP has no separately released editions, so no edition is asked and an
  agent of any version is matched.
- Each line (8.3, 8.4) is updated on its own; the action plan says
  "Update PHP 8.3 to 8.3.36" and how such a PHP is replaced: a newer `php`
  image tag, or a rebuild from the php.net release.
- CVEs NVD has not analysed yet are not matched until it does (in November
  2026 the fixes of 19 November, such as CVE-2026-126714, had no NVD
  configuration yet); the line's end-of-life finding is unaffected.

#### Apache httpd outside a package manager

Apache ships httpd as source, so an httpd no package owns is Apache's
release. It is reported as the runtime `apache-http-server` (lifecycle from
endoflife.date) and matched by its release against httpd's NVD records
(`apache:http_server`, feed `nvd:vendor-builds`):

- The agent and image scans look for an `httpd` binary in the runtime
  locations, which include `/usr/local/apache2/bin` (the official `httpd`
  images and the default prefix of a source build) and `/opt/*/bin`. On a
  host the agent runs `httpd -v` under the rules for running binaries; in an
  image nothing is run and the release is read from the version string
  compiled into the binary (`Apache/2.4.72 (Unix)`). An httpd with no
  readable version is listed without one, never as clean.
- A build whose platform names a vendor (`Apache/2.4.57 (Red Hat)` from Red
  Hat JBoss Core Services) backports fixes under its own numbers: it is
  reported with the edition `vendor-build` and stays `unsupported` with the
  reason (lifecycle is tracked). IBM HTTP Server and Oracle HTTP Server print
  their own names and are not read as Apache's release.
- The distributions' `apache2` and `httpd` packages own their binaries, are
  inventoried as packages and keep their distribution's advisories.
- Whether the module a CVE is in (`mod_http2`, `mod_ssl`) is loaded is not
  read, so every affected release is reported; the action plan says "Update
  Apache HTTP Server 2.4 to 2.4.72" and how such an httpd is replaced.
- Records NVD has not analysed yet are matched once it does.

#### Tomcat outside a package manager

Apache ships Tomcat as a tarball, so a Tomcat no package owns is Apache's
release. It is reported as the runtime `tomcat` (lifecycle from
endoflife.date) and matched by its release against Tomcat's NVD records
(`apache:tomcat`, feed `nvd:vendor-builds`):

- The agent and image scans look in `/usr/local/tomcat` (the official
  `tomcat` images), `/usr/local/apache-tomcat*`, `/opt/tomcat*`,
  `/opt/apache-tomcat*` and `/opt/*/tomcat` for a directory with
  `bin/catalina.sh` and `lib/catalina.jar`. Nothing is run: the release is
  read from `lib/catalina.jar`'s `ServerInfo.properties`, or else from
  `RELEASE-NOTES`, or else, for `/usr/local/tomcat` only, the image's
  `TOMCAT_VERSION`. A Tomcat with no readable version is listed without one,
  never as clean.
- A vendor's build whose version carries a suffix (Red Hat JBoss Web Server
  prints `Apache Tomcat/9.0.62.redhat-00010`) backports fixes under its own
  numbers: it is reported with the edition `vendor-build` and stays
  `unsupported` with the reason (lifecycle is tracked).
- The distributions' `tomcat9` and `tomcat10` packages are inventoried as
  packages and keep their distribution's advisories.
- Each line (9.0, 10.1, 11.0) is updated on its own; the action plan says
  "Update Apache Tomcat 10.1 to 10.1.58" and how such a Tomcat is replaced.
- Records NVD has not analysed yet are matched once it does; milestone
  builds (`11.0.0-M20`) are not read.

Not matched: vendor builds the catalogue does not list (Docker Compose and
Buildx, whose NVD records name no product or versions, the runc bundled in
`containerd.io`, Kibana, Logstash, OpenSearch, InfluxDB, Telegraf,
GitLab, Jenkins, Kubernetes, SQL Server, Temurin, Corretto; Grafana unpacked
from Grafana's tarball, as in the grafana/grafana image), packages with versions of their own
built alongside a product (PECL extensions such as `php8.3-redis`, PGDG's
`libpq5`), and CVEs NVD has not analysed yet (NVD's backlog), as for Windows
programs. Ondřej Surý's and Remi's builds of PHP lines past end of life may
carry backported fixes NVD does not know of; their rows say so, and the
line's end-of-life finding is the one to act on. Builds from a repository
whose version looks like the distribution's are not recognised (the agent
does not record which repository a package came from).

### Java web applications

A Java web application deployed in a servlet container is not a package any
vulnerability source lists by name. The host agent finds them in the
`webapps` directories of Tomcat and Jetty (see
[install.md](install.md#applications-deployed-on-the-host)) and reads two things:

- **The libraries bundled in `WEB-INF/lib`** (unpacked, or inside a `.war`
  file the container runs as it is) are read by the [Java stack pack](packs.md)
  from each JAR's `META-INF/maven/<group>/<artifact>/pom.properties` and
  reported as `pkg:maven/<group>/<artifact>`, so OSV's Maven advisories apply
  (Apache Axis 1.4 is `pkg:maven/axis/axis@1.4`). Without the pack they are not
  read: the application gets an `unsupported` coverage item
  (`maven:jar:<directory or file>`, "N JAR files: the libraries bundled in
  them are read by the Java stack pack, which is not enabled on this server"),
  counted under **Admin → Coverage gaps** as "JARs of deployed Java web
  applications", and the application is reported with that gap rather than
  left out as empty. JARs without Maven metadata are counted by the pack, not
  identified.
- **The application itself**, when it is one of the curated Java web
  application catalogue (`internal/javaapps/catalogue.json`), read from its own
  files and matched by its release against the product's NVD records (feed
  `nvd:java-apps`, read only when one is deployed somewhere):

| Product | Read from | NVD products |
|---|---|---|
| Apache Roller | `ro.version` in `roller-version.properties`, which Roller loads from its classpath: `WEB-INF/classes` (5.2 and 6.1 releases), or the root of one of its own JARs in `WEB-INF/lib` (`roller-business.jar` in 4.0, `roller-weblogger-business-<version>.jar` in 5.0) | `apache:roller` |
| GeoServer | `version` in `META-INF/maven/org.geoserver/gs-main/pom.properties` inside `WEB-INF/lib/gs-main-<version>.jar` (groupId `org.geoserver`, artifactId `gs-main`), which every GeoServer WAR and binary distribution ships | `geoserver:geoserver`, `osgeo:geoserver` |
| PingIDM | Not a servlet application: it runs from its own installation directory (`openidm/` from Ping's zip, often renamed), found by `startup.sh` beside `bundle/openidm-<module>-<version>.jar`. The release is the one the names of those JARs agree on | `pingidentity:pingidm` |
| Metabase | Not a servlet application: it runs as one uberjar, `metabase.jar` (`/app/metabase.jar` in the official `metabase/metabase` and `metabase/metabase-enterprise` images), found in any directory the walk reaches. The release is `tag=` in `version.properties` at the root of the jar (`v0.63.5` open source, `v1.63.5` Enterprise) | `metabase:metabase` (sw_edition `-` and `enterprise`) |
| TeamCity (On-Premises) | Its own Tomcat runs the server as `webapps/ROOT` of the installation directory (`TeamCity/` from the release tarball, often `/opt/teamcity`), found like any application in a `webapps` directory the walk reaches. The release is `Display_Version` in `serverVersion.properties.xml` at the root of `WEB-INF/lib/build-version.jar` (`2026.2.3`, with `Build_Number` `239430`) | `jetbrains:teamcity` |
| Movable Type | Not Java: a Perl CGI application unpacked into a web root or cgi-bin (`/var/www/cgi-bin/mt`, `/var/www/html/mt`, an account's `public_html/mt`, `/usr/lib/cgi-bin/mt`), found by `mt.cgi` beside `lib/MT.pm` in any directory the walk reaches, and in `/usr/lib/cgi-bin` and `/usr/local/apache2/cgi-bin` or a directory directly in them. The release is the third value assigned to `$PRODUCT_NAME, $PRODUCT_CODE, $PRODUCT_VERSION` in `lib/MT.pm` (`9.3.3`), checked against `$VERSION` (`9.003003`) from 8.0 on | `sixapart:movable_type` (sw_edition `-` and `advanced`; Premium's own 2.x numbering is not read) |
| GLPI and its GenericObject plugin | Not Java: a PHP application unpacked from its release tarball into a web root (`/var/www/glpi`, `/var/www/html/glpi`; `/var/www/glpi` in the `glpi/glpi` image), found by `inc/includes.php` beside `inc/relation.constant.php` in any directory the walk reaches. The release is `define('GLPI_VERSION', ...)` in `src/autoload/constants.php` (11.0 on) or `inc/define.php` (up to 10.0), checked against the `version/<release>` manifest when there is one; the GenericObject plugin's is `PLUGIN_GENERICOBJECT_VERSION` in `plugins/genericobject/setup.php` or `marketplace/genericobject/setup.php` | `glpi-project:glpi`; `glpi-project:genericobject` (target software `glpi`) |
| PaperCut NG and PaperCut MF | Not a servlet application: the print management server runs from its installation directory on Linux (`/home/papercut`, the `papercut` user's home, which PaperCut recommends; `/opt/papercut`; `/usr/local/papercut`), found by `server/version.txt` beside `server/server.properties` in any directory the walk reaches, a home directory itself and `/usr/local/papercut`. The release is `version-major`, `version-minor` and `version-patch` in `server/version.txt` (`25.0.11`, with `version-build` `75758`); its `name` (`PaperCut NG` or `PaperCut MF`) picks the product, and a release with a `version-suffix` is not taken | `papercut:papercut_ng`; `papercut:papercut_mf` (AND configurations only where they allow Linux) |
| Dolibarr ERP/CRM | Not Java: a PHP application unpacked from its release archive into a web root (`/var/www/dolibarr/htdocs`, `/var/www/html/dolibarr/htdocs`; `/var/www/html` in the `dolibarr/dolibarr` image), found by `filefunc.inc.php` beside `main.inc.php` and `master.inc.php` (the `htdocs` folder the web server serves) in any directory the walk reaches, or in the `htdocs` folder of a directory it reaches (the top of the archive). The release is `DOL_MAJOR_VERSION` and `DOL_MINOR_VERSION` in `version.inc.php` (23.0 on: `24` and `0.5`) or `define('DOL_VERSION', ...)` in `filefunc.inc.php` (up to 22.0); a build with a suffix (`25.0.0-beta`, `-alpha`, `-rc1`) is not taken. The dolibarr.org `.deb` and `.rpm` (`/usr/share/dolibarr/htdocs`) are outside the discovery bases and left to the package database | `dolibarr:dolibarr_erp\/crm`; `dolibarr:dolibarr` |

Roller is reported as `pkg:generic/apache-roller` (confirmed confidence, with
the file it was read from), and its findings are grouped in the action plan
as one "Update Apache Roller to …" per application. NVD's record for the
actively exploited CVE-2026-129448 (unauthenticated XML-RPC deserialisation)
covers 4.0 up to 6.1.5. **NVD does not record any affected version for
CVE-2026-82384, the same flaw in Roller 6.1.5** (its status is "Deferred"),
so 6.1.5 is not reported as affected by it, and NVD's fixed version for
CVE-2026-129448 is 6.1.5: every Roller row says so, and the update advice
names 6.1.6, the release that fixes both. A development build
(`6.1.6-SNAPSHOT`) is `unsupported`. CVEs NVD has not analysed yet are not
matched, as for vendor builds.

GeoServer is reported as `pkg:generic/geoserver` (confirmed confidence, with
the `gs-main` JAR it was read from) and matched against both NVD products,
which include the actively exploited CVE-2024-36401 and CVE-2025-58360. **NVD
had no record yet for the flaws GeoServer published on 23 November 2026**
(CVE-2026-120705 and CVE-2026-129243, both actively exploited, and
CVE-2026-129242, -129244 and -129245, fixed in 2.27.7, 2.28.6 and 3.0.2): they
are matched once NVD records their affected versions, and every GeoServer row
says so until then. GeoServer's own modules and GeoTools in `WEB-INF/lib`
(`org.geoserver:gs-wfs-core`, `org.geotools:gt-metadata`) are Maven packages,
matched through the Java stack pack. PingIDM is reported as `pkg:generic/pingidm` (confirmed confidence, with the
`openidm-*` JAR whose name gave the release) and matched against NVD's
`pingidentity:pingidm` records, which include CVE-2026-80325 and CVE-2026-80326
(both in CISA's KEV catalogue since 4 December 2026). **The release alone does
not show whether those two are fixed:** Ping says 8.1.2, 8.0.3 and 7.5.4 are
unaffected by default only as new installations, and an installation upgraded
to them needs the configuration update in Ping's advisory; NVD lists no fix for
the 7.3 and 7.4 lines. Every PingIDM row says so. JARs naming different
releases (a half-finished upgrade) leave the release unknown: the application
gets a `failed` `pingidm:<bundle directory>` coverage item instead of a
release. Metabase is reported as `pkg:generic/metabase` (confirmed confidence,
with the jar it was read from) and matched against NVD's `metabase:metabase`
records, which include CVE-2026-72898 (unauthenticated SQL injection through
`/api/session/reset_password`, in CISA's KEV catalogue since 11 August 2026).
NVD gives the open-source ranges (0.x) with sw_edition `-` and the Enterprise
ones (1.x) with sw_edition `enterprise`; both are read, and as the two editions
are numbered apart, each release matches only its own edition's ranges. The
jar is read as data and never run: it holds about 300,000 entries, so only its
central directory is streamed (at most 2,000,000 entries) and only
`version.properties` (at most 64 KiB) is decompressed. Whether a proxy blocks
`/api/session/reset_password` (Metabase's workaround) is not read, and every
Metabase row says so. A jar whose `version.properties` is missing, unreadable
or names no release (`vUNKNOWN`, a pre-release such as `v0.64.0-RC1`) gets a
`failed` `metabase:<jar>` coverage item instead of a release. TeamCity is reported as
`pkg:generic/teamcity` (confirmed confidence, with `build-version.jar`) and
matched against NVD's `jetbrains:teamcity` records, which include
CVE-2026-136858 (build agent impersonation, in CISA's KEV catalogue since 10
December 2026). **JetBrains' security patch plugin fixes that CVE without
changing the release**, so a server with only the plugin is still reported as
affected, and every TeamCity row says so. A `build-version.jar` that cannot be
read or names no release gets a `failed` `teamcity:<jar>` coverage item instead
of a release. Build agents and TeamCity on Windows servers are not identified.
Other Java web applications (Jenkins,
Confluence, a company's own WAR) are reported by their libraries only.

### Coverage-gap report

Instance administrators see what Stackurity cannot check across every
workspace under **Admin → Coverage gaps** (`GET /api/v1/admin/coverage-gaps`):
files a scan found that no built-in reader or installed stack pack reads, by
kind (`mix.lock`, `rebar.lock`, `Package.swift`, `Package.resolved`,
`Podfile.lock`, `conanfile.txt`, `conanfile.py`, `conan.lock`, `vcpkg.json`,
`uv.lock`, `pdm.lock`, `deno.lock`, `bun.lock`,
`bun.lockb`, `build.sbt`, and Maven, Gradle and Cargo files and deployed
Java web applications' JARs without their stack pack), and application files the agent's user may not read; components with no vulnerability source, by package type and
reason (vendor builds per repository; installed Windows programs outside the
curated catalogue, and those it recognises but does not match, as "Windows
programs"; Java web applications at a release the catalogue does not read);
and products with no lifecycle match.
Each is counted by assets and workspaces. The report names no workspace,
asset, path or package. The new file kinds are reported by agents and scans
from this release on; older agents report only the kinds they knew.

## Oracle Linux

OSV has no Oracle Linux data. Oracle publishes its security advisories (ELSA) as OVAL, one file per release (`https://linux.oracle.com/security/oval/com.oracle.elsa-ol9.xml.bz2`; Oracle Linux 7: 3.4 MB, 8: 5.8 MB, 9: 3.6 MB, 10: 1.3 MB compressed, as of October 2026). The feed `elsa:Oracle Linux` is created when an Oracle Linux host or image is in inventory (`distro=ol-<version>`), reads every 6 hours the files of the releases in inventory and no others, and parses each as a stream: it holds a compact record of each definition and the test, object and state index, never the document (the Oracle Linux 8 file, 110 MB of XML, peaks at about 150 MB of memory and parses in about 4 s). Files are refused above 64 MB compressed or 1 GiB uncompressed.

**What is stored.** Each ELSA becomes one advisory per release, `OL9-ELSA-2023-12850`, aliased to `ELSA-2023-12850` and to its CVEs (an id with Oracle's revision suffix keeps it, `OL9-ELSA-2026-61581-0`, and is aliased to the base id `ELSA-2026-61581` too) (so KEV, EPSS and search apply, and the finding is keyed by the CVE as for Red Hat advisories), with Oracle's severity, the highest CVSS v3 vector of its CVEs, and links to Oracle's errata and CVE pages. Bug fix and enhancement advisories (ELBA, ELEA) are not read. One definition can cover several releases (an Unbreakable Enterprise Kernel advisory for Oracle Linux 8 and 9), so each release's file contributes only its own release's branches and owns its own advisories.

**Matching.** Packages are matched by binary package name and compared with rpm rules, epoch included, so Oracle's rebuilds of Red Hat packages (`2.34-60.0.3.el9`, `.0.1` releases) compare as rpm compares them: `7.76.1-23.0.1.el9_2.1` is at or above Red Hat's `7.76.1-23.el9_2.1`. Where a release's branch says more than "earlier than":

- **Unbreakable Enterprise Kernel.** `kernel-uek*` and UEK's `bpftool` carry their line (UEK R6 `5.4.17`, R7 `5.15.0`, R8 `6.12.0`) in Oracle's own data; each fix applies only to its line, so a UEK R7 kernel is never compared with an R8 fix, nor the Red Hat compatible kernel's `bpftool` 4.18 with UEK's. The `el9uek` releases compare like any rpm release. Kernel findings are then reported once per kernel version (see [Kernels](#kernels)).
- **Ksplice and FIPS builds.** Ksplice userspace builds (`glibc-2:2.34-60.0.3.ksplice1.el9`) and FIPS builds (`gnutls-10:3.7.6-23.el9_3.4_fips`) carry another epoch and have their own advisories. A package whose release says `ksplice` or `fips` is matched against those, and a regular build never is (otherwise every regular host would be "below" an epoch 2 or 10 fix). Advisories for the regular packages apply to every build, as in Oracle's OVAL.
- **Module streams.** Oracle's branches for a module's packages say which stream must be enabled ("Module container-tools:ol8 is enabled"), and each entry records it. Agents released after 0.15 report the host's enabled streams (read from `/etc/dnf/modules.d/*.module` on Oracle Linux, RHEL, Rocky and AlmaLinux 8 and 9; asset attribute `dnf_modules`). An entry for another stream of a module the host has enabled is not applied: a `container-tools:4.0` host's `podman` 2:4.0.2 is no longer reported against `container-tools:ol8`'s 4:4.9.4 fix, nor `nodejs:20`'s `npm` 10 against `nodejs:18`'s. The package's row says which streams' advisories were left out and which stream the host has ("advisories for module stream container-tools:ol8 were not applied: this host has container-tools:4.0 enabled"). When the stream is the start of the fixed version (`nodejs:18` and `1:18.20.4-1.module+el8.10.0...`), the fix also applies only to that stream's versions, as for the UEK lines, which keeps those streams apart for hosts that report none.
- **Architecture.** Oracle's branches are per architecture ("Oracle Linux arch is aarch64"). Where a package's fix differs by architecture (virt:ol's `libvirt` was built as `...+20363` for aarch64 and `...+20365` for x86_64), or a package is listed for some architectures only (the Red Hat compatible `kernel` for x86_64, `kernel-uek64k` for aarch64), the entry records its architectures and applies only to packages of those, read from the rpm's own architecture (the `arch` qualifier every agent version and Syft report). A 32-bit x86 package takes the x86_64 entries, as on its host. A `noarch` package, or one reported without an architecture, says nothing of its host, so every entry applies to it, as before; where the fix is the same on every architecture (nearly every entry), nothing changes. About 5,200 Oracle Linux 8 and 9 entries each are limited this way, 79 of them on Oracle Linux 8 with a fix that differs by architecture.
- **Signing key.** Each of Oracle's package tests sits next to "signed with the Oracle Linux N key" (`82562ea9ad986da3` for Oracle Linux 8, `bc4d06a08d8b756f` for 9 and 10, `72f97b74ec551f03` for 7); each entry records those key ids. Agents released after 0.15 report each rpm's signing key (evidence `signing_key`, `none` for an unsigned package). A package signed with another key (EPEL's, a vendor's, a rebuild) or unsigned is not Oracle's build: a match is still reported, never hidden, but as **needs validation** (evidence `match.ambiguous: signing_key_mismatch`, with `signing_key` and `advisory_signing_keys`; severity unknown until checked) rather than confirmed, and the package's row says so even when nothing matched ("this package is signed with key ..., not Oracle's ..."). Hiding it would lose a real issue when the build is a rebuild of Oracle's source; confirming it would claim Oracle's fix describes someone else's build. Packages from older agents and SBOMs, which carry no key, are matched as before. Known vendor repositories are still excluded by name first (see [Packages from vendor repositories](#packages-from-vendor-repositories)).
- Where a branch lists two fixes for one package on one architecture and version line (a z-stream rebuild), the higher one counts: OVAL reads them as alternatives.
- Where a definition lists fixes for one package on several version lines without a pattern (Oracle Cloud Native Environment's `kubeadm`, `kubectl` and `kubelet` 1.22.16, 1.23.14 and 1.24.8 in one advisory; `istio`), each line (major.minor) is its own range: a 1.23 host is compared with the 1.23 fix, never with 1.24's. A version below or between the listed lines is on none of them: it is reported, with no fixed version, as **needs validation** (evidence `match.ambiguous: version_line_unlisted`, severity unknown until checked), never as a plain match. A version above every listed line is past every fix, as in OVAL. This happens for about 50 packages of Oracle Linux 7 and 8 advisories and none of 9 and 10.

**Robustness.** A file that cannot be read (an outage, a truncated or corrupted download, a size limit) does not hold up the other releases: the sync stores what it read, re-evaluates, succeeds with a warning (shown as the feed's last error) and reads that file again next time, keeping what it last read of that release meanwhile. A file that lists no advisory for its release, or fewer than half of those stored for it, is refused the same way, so a truncated download never withdraws a release's advisories. An advisory a good file no longer lists is withdrawn and its findings close as withdrawn. The sync fails only when no file could be read. A release Oracle publishes no file for is "not evaluated" with the reason, never clean; Oracle Linux 5 and older have no source.

**Not checked** (the same as for the OSV-based Red Hat family unless said):

- Module streams when the host's are not known: from older agents, SBOMs and images scanned without the agent, streams that are not a version (`container-tools:ol8`, `virt:ol`) and packages whose version is not the stream's (`npm`, `nodejs-packaging`) are compared across streams as before, so such a host on an older stream can be reported against a newer stream's fix. The same holds for a module that is not enabled (after `dnf module reset`, its packages stay installed): Oracle's test would call them unaffected, and they are compared with every stream's advisories rather than dropped. The OSV data for Rocky Linux and AlmaLinux names no stream, so the same limit applies there.
- The architecture of a `noarch` package's host: every architecture's entries apply to it (where the fix differs by architecture, the higher one decides).
- Ksplice live kernel patches (`uptrack`): a kernel patched in memory is reported until its package is updated.

The second check re-derives these findings with its own reading of the release, build channel, architecture and module stream.

## Windows missing updates

Windows does not install security fixes package by package: each month's cumulative update replaces the operating system files and raises the build's update revision (the registry's `UBR`, the last part of `10.0.20348.4294`), and contains every earlier fix. Microsoft's [Security Update Guide](https://msrc.microsoft.com/update-guide) publishes, for each CVE and each Windows release, the update (KB) that fixes it and the build it brings. Stackurity compares the host's build and update revision with those builds: no agent change is needed, and the agent's existing `os_version` is enough.

**Feed.** `msrc:Windows` reads the Security Update Guide's CVRF API (`api.msrc.microsoft.com/cvrf/v3.0`, one document per month) and is created when a Windows host is in inventory. Every 6 hours it reads the index (about 50 KB), which says when each monthly document last changed, and downloads only the changed documents: a Patch Tuesday release (about 17:00 UTC on the second Tuesday) and later revisions are read within 6 hours. Every 30 days it reads every document in its window again. A document that cannot be read does not hold up the others: the sync stores what it read, re-evaluates, succeeds with a warning (shown as the feed's last error) and reads only that document again next time, keeping what it last read of it meanwhile; the sync fails only when no document of the window can be read. A document that lists no CVEs, or fewer than half of those stored for its month, is refused the same way, so a truncated download never withdraws a month of advisories. Each CVE of a document is stored as an advisory `MSRC-<month>-<CVE>` (aliased to the CVE, so KEV and EPSS apply as for any finding), with Microsoft's severity rating and CVSS vector.

**Window: the last 24 months** (`STACKURITY_MSRC_MONTHS`, 1 to 120). Cumulative updates make the window a question of how many old CVEs are named, never of whether a host is reported: a host older than the window is below every fixed build in it, so it gets a finding for every CVE in the window (about 3,800, 43 of them in KEV, as of October 2026) and the fix to the latest update, and its coverage and fix say its build predates the data. 24 months covers the whole life of Windows Server 2025 and Windows 11 24H2 so far and the whole 24-month servicing of a Windows 11 Home or Pro release, at about 140 MB for the first sync (the monthly documents have grown to 5 to 30 MB in 2026). Documents that leave the window are kept.

**Update lines.** Every edition, Server Core installation and processor architecture of a release take the same update and build, so a release is one line:

| Host | Line | Build |
|---|---|---|
| Windows Server 2016, 2019, 2022, 2025 | Server 2016, 2019, 2022, 2025 | 14393, 17763, 20348, 26100 |
| Windows Server, version 23H2 (annual channel) | Server 23H2 | 25398 |
| Windows 10 1507, 1607, 1809 (LTSB/LTSC) | 10 1507, 10 1607, 10 1809 | 10240, 14393, 17763 |
| Windows 10 21H2, 22H2 | 10 21H2, 10 22H2 | 19044, 19045 |
| Windows 11 22H2, 23H2, 24H2, 25H2, 26H1, 26H2 | 11 22H2 ... 11 26H2 | 22621, 22631, 26100, 26200, 28000, 26300 |

The build decides the line, as for end of life; the product name tells Server from client (Windows 11 calls itself "Windows 10" in `ProductName`), and the edition does not matter. Windows Server 2019 and the 1809 semi-annual channel release share build 17763; the year in the name tells them apart. The agent does not report the architecture, and does not need to: Microsoft lists the same fixed build for x64, ARM64 and 32-bit. Where Microsoft gives a sibling release's build (10.0.19044.x for Windows 10 22H2, 10.0.22631.x for Windows 11 22H2: releases that share one update through an enablement package), the update revision is what counts. A fixed build of any other line is ignored.

**Findings.** One finding per CVE whose fixed build is above the host's (compared as numbers: .887 is before .4294), keyed by the CVE, with the fixed build as the fixed version and in the evidence `kb` ("KB5066782"), `kb_url`, `fixed_build`, `installed_build`, `update_line` and `update_released` (the Patch Tuesday of the update's month). When Microsoft lists two fixes for one release in a month (the Patch Tuesday update and an out-of-band one that completed the fix, as for CVE-2025-59287), the higher build is the fix. A CVE in several monthly documents is grouped by CVE and the highest fixed build counts. A release Microsoft lists as affected without a fixed build is not reported. When a release has passed its end of life, a fix released after that date comes only with paid Extended Security Updates: the finding says so (`requires_subscription`), as for Ubuntu Pro, and the action plan puts it in the release upgrade.

**Action plan.** Cumulative updates contain every earlier fix, so a host's findings are one fix: install the newest update among them ("Install Windows update KB5126655", with the build and month), listing the updates the findings were first fixed in. Hosts that need the same update are one fix in the plan's "by fix" view.

**Not evaluated, and shown as such** (coverage `unsupported` with the reason, counted under **Admin → Coverage gaps** as "Windows hosts", never shown as fully patched):

- **Hotpatching**: Windows Server 2022 Datacenter: Azure Edition always; Windows Server 2025 and Windows 11 Enterprise hosts enrolled in hotpatching while their build is a hotpatch build Microsoft lists. Hotpatch builds are not numbered like cumulative updates.
- **Windows Server 2012 R2 and older, Windows 7, 8 and 8.1**: their updates are paid Extended Security Updates or have ended, and their builds are numbered 6.x. End of life is evaluated.
- **.NET Framework, Office and servicing stack updates**: they are not part of the cumulative update's build. Every evaluated Windows row says "cumulative updates only", and the agent's unsupported `windows:hotfixes` scope (installed KBs are not read) is counted under unread files in the coverage-gap report.

Not evaluated (`not_evaluated`, with the reason): a version without an update revision, a release with no updates in the window (Windows 11 21H2, semi-annual channel Server), and any release whose line cannot be told (see below). The second check re-derives these findings with its own table of lines and its own dotted-number comparison.

## Windows programs

The Windows agent reads every installed program from the registry's Add/Remove Programs entries (`HKLM\...\Uninstall`, 64-bit and 32-bit views): its `DisplayName`, `Publisher` and `DisplayVersion`. Matching programs by name against NVD's product dictionary gives wrong answers ("Google Chrome Helper", "Java Auto Updater" and "Microsoft Edge Update" are not the program they name), so only programs in Stackurity's **curated catalogue** are matched: [`internal/winprograms/catalogue.json`](../internal/winprograms/catalogue.json), a versioned document embedded in the binary. Each entry gives the names and publishers it accepts (anchored patterns, so a lookalike never matches), how its version is read, and its advisory source, and was checked on 2026-10-30 against real registry entries ([`testdata/registry.json`](../internal/winprograms/testdata/registry.json), each with the published inventory it came from) and against what its source returns. A program not in the catalogue is a coverage gap (`unsupported`, "not in the curated catalogue of Windows programs"), never clean.

| Program | Source | Notes |
|---|---|---|
| Google Chrome | NVD (`google:chrome`) | Four-part versions. Beta, Dev and Canary are other names and not matched. Configurations for other platforms (Chrome on Android, or a fix NVD records for macOS and Linux only) are not applied. |
| Microsoft Edge | Microsoft's Security Update Guide (through `msrc:Windows`) | The Edge build that fixes each CVE, including the Chromium CVEs Edge takes in (709 in the 2026-Oct document), per major version (see **Fixes per line** below): Microsoft usually lists Stable's fix only: an older Stable major is confirmed affected with Stable's fix, while an Extended Stable install, still updated, gets those CVEs as one coverage note on its row rather than findings. |
| Mozilla Firefox | Mozilla's security advisories (MFSA) | One rolling release line: every version before the fix is affected. NVD has not analysed close to half of Mozilla's recent CVEs, so it is not used. |
| Mozilla Firefox ESR, Thunderbird | Mozilla's security advisories (MFSA) | Fixes per line (ESR 115.16.1 fixes the 115 line, ESR 128.3.1 the 128 line; Thunderbird's ESR 153.6 and monthly 159 likewise). ESR is never given a release-only fix, and a supported ESR or Thunderbird ESR install is never given a later line's fix; an ended ESR line or an older monthly Thunderbird is. |
| .NET Runtime, ASP.NET Core Runtime | Microsoft's Security Update Guide | The runtime version fixing each CVE per line (".NET 8.0 runtime installed on Windows": 8.0.32). Lines install side by side, so each is its own update in the action plan. The version is read from the entry's name: its registry version is the MSI's (64.108.52182). SDK versions are not read. A line Microsoft no longer lists a fix for (an out-of-support .NET 6) is confirmed affected with the next listed line's fix. Host, Host FX Resolver, SDK and targeting pack entries are not matched. |
| Adobe Acrobat and Acrobat Reader | NVD (`adobe:acrobat_dc`, `acrobat_reader_dc`, `acrobat_reader`: Continuous; `acrobat`, `acrobat_reader`: Classic) | Two entries, chosen by version: Continuous builds end in 2xxxx (26.001.21346), Classic in 3xxxx (24.001.30264). Ranges for one track are never applied to the other. |
| 7-Zip, WinRAR, PuTTY, WinSCP, Notepad++, Git for Windows, Python, Node.js, Zoom Workplace, OpenSSL for Windows (Shining Light), Wireshark, LibreOffice, Foxit PDF Reader | NVD (the product's CPE) | Versions as the installers write them: 7-Zip's MSI records 26.02.00.0 for 26.02, PuTTY's 0.83.0.0 for 0.83, Python's registry version encodes the release level (3.12.10150.0), so Python's is read from the name, and Git for Windows keeps its rebuild number (2.53.0.2). Only Python's bundle entry is matched, not its parts, and for Python (whose lines install side by side) a range whose fix is on another line is not that line's fix: NVD's "before 3.12.4" does not say whether 3.11 was affected, so a 3.11 install below it gets a finding that needs validation (`version_line_unlisted`, no fix offered), while a range starting on another line (3.12.0 to 3.12.4) is not applied. NVD records many CPython CVEs that way ("before 3.13.x", no start version), so an older but patched Python line carries some such rows: 9 to 16 needs-validation findings per install as of October 2026, each with no fix offered. Zoom's per-machine MSI records major.minor.build (7.0.33767), which names no release: it is not evaluated. |
| TeamViewer | Stackurity's [curated records](#advisories-osv-does-not-tie-to-a-package-yet) only | NVD deferred analysis of TeamViewer's CVEs since 2024 (CVE-2024-7479), so only the CVEs Stackurity curates are matched, today CVE-2026-125690 (TV-2026-1017, unauthenticated remote code execution, fixed in 15.84.7 and on the legacy lines in 15.64.12, 14.7.48883 and 13.2.36233). Every TeamViewer row says so: a version with no finding may still have other vulnerabilities. TeamViewer installed from its own Linux packages (`teamviewer`, `teamviewer-host`) is not matched. |

Recognised but **not matched**, each with the reason on the row (`unsupported`, counted as "Windows programs" in the coverage-gap report):

| Program | Why |
|---|---|
| Oracle Java SE (JRE and JDK) | NVD records Oracle's Java CVEs as the latest affected update of each supported line only (8u491, 17.0.19), so earlier updates and unsupported lines (Java 24) would look clean. Oracle's Critical Patch Update data is not read yet. |
| Eclipse Temurin | No advisory source names Temurin builds, and Oracle's Java SE CVEs do not all apply to OpenJDK builds. |
| Oracle VirtualBox | NVD records the latest affected release only ("the supported version that is affected is 7.2.16"). |
| AnyDesk, FileZilla Client | NVD lists most of their recent CVEs as the one version tested, not as a range. |
| VLC media player, KeePass | NVD has analysed none of their CVEs since 2023. |
| VMware Tools | NVD deferred analysis of its recent CVEs (CVE-2025-22230). |
| Microsoft Edge WebView2 Runtime | Microsoft's advisories list Edge, not the WebView2 Runtime. |

**Matching.** A program's version is compared as dotted numbers (`138.0.7204.93` is below `138.0.7204.96`). One installation can appear as two entries (the 32- and 64-bit registry views, "7-Zip 24.08" and "7-Zip 24.08 (x64)", or the ASP.NET Core runtime and its shared framework): per host, program and version, the findings are reported once, on the 64-bit view's entry, and the other entry's coverage says so. An entry with no `Publisher` is matched by name and its findings need validation (severity withheld, priority lowered by the risk policy's needs-validation multiplier). An entry with another publisher is not matched. Findings are keyed by CVE, so KEV and EPSS apply, and the evidence names the program, the catalogue version and the registry name. The second check re-derives each one with its own reading of the catalogue.

**Fixes per line.** Where a source lists fixes per release line (Edge, .NET, ASP.NET Core, Firefox ESR, Thunderbird), a version is compared with its own major version's fix, and a version above every listed line is past every fix and not affected. A version on a line the issue lists no fix for, below the lowest or between two, depends on whether that line is still updated, meaning the source lists a fix on it on or after the issue's date:
- **Still updated** (Edge's Extended Stable, a supported Firefox ESR line, Thunderbird's ESR): the issue may never have reached it, or its fix is not listed. There is nothing to do on the host, so these issues are one note on the row ("N CVEs name only other release lines of Microsoft Edge …"), not findings.
- **No longer updated** (an older Edge Stable major, an older Thunderbird monthly release, an ended ESR line, .NET 6): it is affected, and the fix is the next listed line's (Edge 154 against a fix in 156 is told to update to 156).

Mozilla's dates come from its whole archive. For Microsoft's programs, a major is still updated when a CVE dated on or after this one lists it next to a higher major (Extended Stable next to Stable, .NET 8 next to .NET 10). The guide's own dates are not used for this: Microsoft adds Chromium CVEs up to a month after Edge fixed them, naming that day's Stable build, so an old Stable major listed alone is no evidence it is still updated. A line listed so on two or more days stays still updated for up to 8 weeks after its last such listing: Extended Stable is listed next to Stable only every few weeks (09-14, 10-16 and 10-26 in 2026), and the Stable-only CVEs in between are not its. A line listed on a single day (a Stable major superseded during a release, such as 153 on 09-18) gets no such grace, so its hosts stay reported, unless it took over from an older line (first listed after that line's last listing), as a new Extended Stable does. The grace ends when a higher major is first listed after the line's last listing: when Extended Stable moves to the next even major, the old line's Stable-only CVEs are reported from that day, while its hosts need to upgrade. For Edge, only even majors (the catalogue's `extended_parity`) take over or end another line's grace: superseded Stable majors are sometimes listed once next to a higher one (151 on 08-11 and 153 on 09-18 in 2026), and such a listing neither gives them the grace nor ends Extended Stable's. .NET has no such option and keeps the plain rule. Documents are read newest first, and these dates are kept between syncs. When a line is listed next to a higher one again, the documents from the month of its previous listing are read again in the same sync, so a CVE is not left reported on a line that turned out to be still updated.

**NVD.** For a program whose source is NVD, every CVE whose configurations name its CPE products is read, with NVD's version ranges. Configurations for another platform (an `AND` with macOS only, a `target_sw` of `android`) or another edition are not applied. Configurations NVD gives no version bound ("all versions"), only a lower bound, or pre-release versions are not used; a program's rows say how many of its CVEs NVD gives no fixed version or bound ("NVD also names 7-Zip in 1 CVE with no fixed version ..."), counted at the last complete read. Where NVD lists affected versions one by one instead of as a range, only those versions are matched. **NVD's backlog**: a CVE NVD has not analysed, or has deferred, has no configuration and is not matched, so a version can be vulnerable without a finding. Programs where this was measured to matter say so on every evaluated row (7-Zip: 6 of the 8 CVEs published in the 120 days to 2026-10-30 had no configuration; Notepad++: none of 12); those where NVD has analysed nothing recent are not matched at all (above). Chrome (5 of 2,000 recent CVEs unanalysed), Acrobat (0 of 33), Wireshark (0 of 12) and Foxit (1 of 33) are well covered.

**Feed.** `programs:Windows` is created when a Windows host is in inventory and reads, every 6 hours, only the catalogued programs installed on some host of the installation:
- NVD: every CVE of the program's CPEs once a week, and the CVEs modified since the last read in between (one request per CPE and 2,000 CVEs; Chrome is about 7,400 CVEs and 31 MB). Requests are spaced 6.5 s apart, as NVD asks of clients without an API key; with `STACKURITY_NVD_API_KEY` they are 0.7 s apart, and the key is dropped from a request redirected to another host. A refusal for the rate (HTTP 403) is retried after 35 s.
- Mozilla: the advisory repository's archive (about 600 KB), read completely each time.

Robustness, as for the other feeds: a program that cannot be read (an HTTP error, a page out of order, fewer CVEs than NVD said it has, a count that changes between pages, a page over 128 MB, an archive over 64 MB or 512 MB uncompressed) does not hold up the others; the sync stores what it read, succeeds with a warning and reads that program again next time, keeping what it last read. A complete read that lists no usable CVE, or fewer than half of those stored for the program, is refused the same way. A CVE a complete read no longer lists is withdrawn and its findings close. The sync fails only when no program can be read. A program never read is `not_evaluated` with the reason. A catalogue change reads every program again.

**Action plan.** A host's findings on one program are one fix: "Update Google Chrome to 156.0.8078.73", the highest fixed version among them, with how the program is usually updated. Programs whose release lines install side by side (.NET and ASP.NET Core per major, Python per minor) get one update per line: "Update .NET Runtime 8 to 8.0.32" and "Update .NET Runtime 9 to 9.0.21", never one update that leaves the other line vulnerable. Hosts that need the same program (and line) at the same version are one fix in the plan's "by fix" view, whatever version each has.

**Not covered**: programs installed for one user only (`HKCU`, such as Python's default install or a user's Chrome) are not inventoried (the agent's `windows:user-programs` scope is unsupported coverage); Microsoft Store apps; programs without an Add/Remove Programs entry (portable copies); OpenSSL linked into other programs; beta and pre-release builds; OpenSSL 1.1.1 and older (letter versions); and applications on Macs: the [macOS agent](#macos) lists them, but this catalogue is not applied to them, so they get no vulnerability findings.

## macOS

The macOS agent ([Macs](install.md#macs)) reads files only, and runs one command, `ioreg`, for the Mac's hardware UUID (its identity, like `/etc/machine-id` on Linux). What each part of the inventory gets:

| Inventory | Reported as | Findings |
|---|---|---|
| macOS version and build (`/System/Library/CoreServices/SystemVersion.plist`, what `sw_vers` prints) | `pkg:generic/macos@14.7` | End of life from endoflife.date `macos` (macOS 14 ended on 2026-09-14). Security updates are **not evaluated**: no source Stackurity reads lists Apple's fixes by macOS version, so the row is `unsupported` ("macOS security updates are not evaluated"), never clean. Pending updates (`softwareupdate --list`) are not read: it contacts Apple's servers and can take minutes; the batch says so (`macos:software-updates`, unsupported). |
| Applications in `/Applications` (and one folder down, such as Utilities) and in each readable `~/Applications`: `CFBundleDisplayName` or `CFBundleName`, `CFBundleShortVersionString`, `CFBundleVersion`, `CFBundleIdentifier`, from XML or binary `Info.plist`; iPhone and iPad apps on Apple silicon from their wrapped bundle | `pkg:generic/<name>@<version>`, evidence `kind: macos-app`, `bundle_id` | **Inventory only.** No vulnerability source is matched for macOS applications yet (`unsupported`, "macOS application: inventory only"). Chrome, Firefox, Zoom and others are listed with their versions, but the Windows program catalogue is not applied to them. A bundle whose `Info.plist` cannot be read is still listed, without a version. Applications in `/System/Applications` are part of macOS and not listed. |
| Homebrew formulae (`Cellar/<formula>/<version>` with `INSTALL_RECEIPT.json`) under `/opt/homebrew` and `/usr/local` | `pkg:brew/<formula>@<version>` (Homebrew's `_1` rebuild suffix dropped; `keg_version` keeps it) | Inventory only (`unsupported`: OSV publishes no Homebrew advisories). Formulae of the runtimes the Linux agent detects (`node`, `python@3.x`, `go`, `ruby`, `php`, `postgresql@N`, `mysql`, `mariadb`, `redis`, `valkey`, `mongodb-community`, `nginx`, `haproxy`, `meilisearch`) are reported as that product (`pkg:generic/nodejs@22.11.0`, evidence `install: homebrew`): **end of life** is evaluated; vulnerabilities only for `nginx` and `node`, which are matched against NVD as the upstream release. Every keg present is reported; `linked: true` marks the one `opt/` points at. |
| Homebrew casks (`Caskroom/<token>/<version>`) | `pkg:brew/cask/<token>@<version>` | Inventory only. A cask whose version is `latest` has no version. |
| Runtimes outside Homebrew: the Go installer (`/usr/local/go/VERSION`), python.org (`/Library/Frameworks/Python.framework`), nodejs.org (`/usr/local/include/node/node_version.h`), and in readable home directories nvm, pyenv, rbenv and asdf (the version is the folder name) | `pkg:generic/<product>@<version>`, `kind: runtime` | End of life; vulnerabilities not matched, as on Linux. Nothing is run to read a version. |
| JDKs (`/Library/Java/JavaVirtualMachines`, `~/Library/Java/JavaVirtualMachines`: `JavaVM.JVMVersion` and `CFBundleIdentifier`) | Temurin, Corretto, Zulu, Microsoft, SapMachine, Liberica and Oracle as their endoflife.date product; others as `jdk` | End of life for the recognised vendors; `jdk` has no lifecycle product (listed in the coverage-gap report). |
| Global npm packages (`/opt/homebrew/lib/node_modules`, `/usr/local/lib/node_modules`, nvm's) and pip packages (Homebrew's and python.org's `site-packages`) | `pkg:npm/...`, `pkg:pypi/...` | **Vulnerabilities** from OSV, as on Linux. |

**Not readable by the agent.** The installer runs the agent as its own unprivileged account, which cannot read users' home directories (they are private to their owner): each one is reported as `skipped` coverage naming the directory (`path:/Users/alice`), and its `~/Applications`, version managers and JDKs are not inventoried. Folders the agent cannot read under `/Applications` or Homebrew are reported the same way. Every such gap names its path, so the server still resolves what was removed elsewhere.

**Bounds.** At most 5,000 applications per folder and 5,000 kegs or casks per Homebrew prefix, 20,000 entries per folder listing and 1 MiB per property list or receipt; past a bound the folder is reported `partial`.

## Windows end of life

The Windows agent reports the operating system as `pkg:generic/windows@10.0.<CurrentBuild>.<UBR>` with the registry's `ProductName`, `EditionID` and `DisplayVersion`. The build number decides the endoflife.date release; the product name and edition tell Server from client and pick between releases that share a build. Server Core, Datacenter, Standard, Essentials, Evaluation and Azure Edition installs of a release share its dates.

| Build | Windows Server release (endoflife.date `windows-server`) |
|---|---|
| 6002, 6003 | 2008 SP2 (`2008-sp2`) |
| 7601 | 2008 R2 SP1 (`2008-r2-sp1`) |
| 9200 | 2012 |
| 9600 | 2012 R2 (`2012-r2`) |
| 14393 | 2016 |
| 16299, 17134 | 1709, 1803 (semi-annual channel) |
| 17763 | 2019 when the product name says 2019; 1809 (semi-annual channel, `1809-sac`) when it has no year ("Windows Server Datacenter") |
| 18362, 18363, 19041, 19042 | 1903, 1909, 2004, 20H2 (semi-annual channel) |
| 20348 | 2022 |
| 25398 | 23H2 (annual channel, `23h2-ac`) |
| 26100 | 2025 |

Windows client (endoflife.date `windows`) is mapped too: the build gives the version (19045 is Windows 10 22H2, 22631 Windows 11 23H2, 26100 Windows 11 24H2; Windows 7 SP1, 8 and 8.1 by build), and the edition the support policy: Home and Pro (including Pro Education and Pro for Workstations) take the `-w` release, Enterprise, Education and Enterprise multi-session the `-e` release, Enterprise LTSC/LTSB `-e-lts` and IoT Enterprise LTSC `-iot-lts`. Windows 11 reports "Windows 10" in its product name; the build decides. Agents older than this change do not send the edition; the product name is used instead.

A finding is raised when the release's endoflife.date `eol` date (end of Microsoft's extended support; for Windows Server 2016, 2027-01-12) has passed, titled "Windows Server 2016 is end-of-life since 2027-01-12", like Linux releases: there is no finding ahead of the date. Paid Extended Security Updates (endoflife.date `eoes`, Windows Server 2012 R2 to 2026-10-13) do not count, as Ubuntu Pro and RHEL ELS do not. The action plan's release upgrade for Windows Server names the newest supported LTSC release.

When the release cannot be told, the operating system row is a coverage gap (`not_evaluated`) with the reason, never supported: a build not in the tables (Insider and newer builds until Stackurity adds them), Windows Server 2003 (one build for RTM, SP1 and SP2) and 2008 R2 without SP1, build 17763 without a product name, a product name whose year disagrees with the build, a client `DisplayVersion` that disagrees with the build, an edition the tables do not know, and products endoflife.date does not track as Windows (Azure Stack HCI, Hyper-V Server). A release missing from the endoflife.date data is a gap too.

## .NET end of life

endoflife.date `dotnet` releases are "8", "6", "3.1". Flagged when the release has ended:

- **Linux distribution packages**: `dotnet-runtime-X.Y` (deb or rpm, any distribution) is .NET X.Y; one finding per installed release, since the SDK and ASP.NET Core runtime pull it in. Red Hat's packages, Microsoft's (packages.microsoft.com) and Ubuntu's .NET backports PPA get the upstream date; Ubuntu's own archive packages are maintained by Canonical while the Ubuntu release is supported (see [Lifecycle of distribution packages](#lifecycle-of-distribution-packages)).
- **NuGet**: `pkg:nuget/Microsoft.NETCore.App` and the runtime packs (`Microsoft.NETCore.App.Runtime.linux-x64` and the like), in a `packages.lock.json` (self-contained apps list the runtime pack), an image scan or an imported SBOM.

Not flagged:

- .NET installed outside a package manager on Linux (the `dotnet-install` script, a tarball under `/usr/share/dotnet`, `/opt/dotnet` or `~/.dotnet`): the agent does not look for it.
- .NET on Windows: the installed programs ("Microsoft .NET Runtime - 8.0.10 (x64)", "Microsoft ASP.NET Core 8.0.10 - Shared Framework") are not matched to endoflife.date, nor is .NET Framework. Their vulnerabilities are matched (see [Windows programs](#windows-programs)).
- An application's target framework (`<TargetFramework>net6.0</TargetFramework>` in a project file): project files are not read, and a framework-dependent app's `packages.lock.json` does not list the runtime.

## Paid support channels

Ubuntu Pro (Canonical) and SUSE LTSS are paid subscriptions for commercial
use. Their advisories are matched, and a finding whose only fixed build is in
one of them is labelled "no free fix" (`requires_subscription`). They are
never the recommended action: the action plan says "Fixed in Ubuntu Pro (paid
subscription); without it, upgrade to a supported release" on an end-of-life
release, and on a supported one, to install the update when the distribution
publishes a free fix. Groups carry `needs` so a team with a subscription can
use it, and findings that need one get no "fix available" bonus in the risk
score.

## Coverage states

Having no findings only means something if the components were checked. The
dashboard, the API and these docs use one vocabulary for that.

Each inventoried component (each row on an asset) is:

| Row coverage | Meaning |
|---|---|
| Checked (`evaluated`) | Matched against the vulnerability feed for its ecosystem and release |
| Stale intelligence (`stale_intelligence`) | Matched, but the feed is past its staleness window, disabled or its last sync failed: newer advisories are missing |
| Not checked (`not_evaluated`) | A source exists but could not be used: the feed has not synced, the release has no advisories in it, the version could not be read, or the distro release is unknown. The reason is shown |
| Unsupported (`unsupported`) | No vulnerability source exists for it: an unsupported ecosystem or distribution, a runtime installed outside a package manager, a Kubernetes or managed-service version (lifecycle only) |
| Awaiting verification (`awaiting`) | Inventoried, not evaluated yet |

Each asset is in one or more states; the most severe, in this order, is its
headline:

| Asset state | When |
|---|---|
| Failed collection (`failed_collection`) | A collector reported a failed scope, or the asset stopped reporting (stale), so the inventory may be incomplete or out of date |
| Stale intelligence (`stale_intelligence`) | Components were checked against stale or failing intelligence |
| Partially evaluated (`partially_evaluated`) | Components could not be checked, the last collection was incomplete, or a scope was only partly read |
| Unsupported (`unsupported`) | Components or collector scopes have no vulnerability source |
| Awaiting verification (`awaiting_verification`) | Inventory has not been evaluated yet, or not within the last 48 hours |
| Healthy and recently evaluated (`healthy`) | None of the above: every scope was collected and every component checked against current intelligence within 48 hours |

The asset page shows problems with how the asset reported above the tabs,
then the components that were not checked split by who acts:

- **Needs you**: the installed version could not be read (no lockfile, a
  version in a form its package manager does not use, an operating system
  release that was not reported, a Windows program with no registry
  version, a Windows build without its update revision), the agent may not
  read an application's files, or another reason the component's row
  names. Each says what to do. The banner is a warning only
  when something needs you.
- **Stackurity doesn't support yet**: no vulnerability source for the
  ecosystem, distribution or kind of software. Nothing for you to do.
- **Resolves on its own**: the vulnerability data has not synced yet. It
  becomes a warning only when the data is past its staleness window.
- **No published advisories**: nothing is published for that release, so
  nothing is known against it. Shown on the component's row, never counted
  as "may be vulnerable".

The Inventory tab marks each component that was not checked with the same
split and can be filtered by it. The Coverage page counts assets by state
and components by who acts. The API returns the same values
(`GET /assets/{id}/coverage-summary`, `GET /coverage/unchecked`, and
`coverage` and `unchecked_reason` on inventory rows).

## How matching is tested

Each supported ecosystem has a corpus of real advisory records, frozen and
trimmed, with installed versions and the verdict each must get, in
[`internal/intel/testdata/corpus`](../internal/intel/testdata/corpus/README.md).
The test runs them through the whole pipeline (download, storage, release
selection, comparison, fixed version, subscription labels, coverage), not
only the version comparators. Every corpus also has cases the system cannot
evaluate, with the explicit response expected.

| Ecosystem | Corpus | What it covers | Cannot evaluate |
|---|---|---|---|
| npm | `npm/` | Pre-release ranges (canary, beta), `last_affected`, several ranges, listed versions, a withdrawn record, a record spanning several ecosystems | A dist-tag (`latest`) instead of a version: not checked |
| Packagist | `packagist/` | Two advisories for one CVE, `v` prefixes, short bounds ("6"), RC versions, withdrawn records, Drupal's own repository | A branch (`dev-master`): not checked |
| PyPI | `pypi/` | Branch ranges, pre-releases (`1.8b1`), `last_affected`, GHSA and PYSEC duplicates, PEP 503 names, withdrawn records | A non-PEP 440 version: not checked |
| Go | `go/` | `v` prefixes, pseudo-versions, the standard library and its `go1.x` spelling, withdrawn records | `(devel)`: not checked |
| Maven | `maven/` | Qualifiers (`2.0-beta9`), three ranges per advisory, listed versions only, withdrawn records | An unresolved `${property}`: not checked |
| RubyGems | `rubygems/` | Pre-releases (`3.0.0.beta1`), several ranges, withdrawn "all versions" records | A string Gem::Version rejects: not checked |
| crates.io | `crates/` | Several introduced/fixed pairs in one range, pre-releases, advisories without a CVE, withdrawn records | A requirement (`1.x`): not checked |
| NuGet | `nuget/` | Per-major ranges, `last_affected` without a fix, pre-releases, withdrawn records | More than four version parts: not checked |
| Pub | `pub/` | `+build` versions, pre-release fixes, single-version advisories, withdrawn records | A constraint (`any`): not checked |
| SwiftURL | `swift/` | Several ranges per record, an ECOSYSTEM range with a two-part fix, pre-releases, `last_affected`, repository names in any letter case, withdrawn records | A branch name: not checked; a registry identity without a URL, CocoaPods: unsupported |
| Hex | `hex/` | Per-minor ranges, the same CVE from the EEF CNA and GitHub, `last_affected` without a fix, pre-releases, withdrawn records | A requirement (`1.x`): not checked; a private organisation's package: unsupported |
| Debian | `debian/` | `+debNuM` backports, epochs (and a version reported without one), per-release fixes, binary to source mapping, withdrawn records | A release without advisories, no distro qualifier, a malformed epoch: not checked; derivatives: unsupported |
| Ubuntu, including Pro | `ubuntu/` | `ubuntu0.22.04.N` updates, Pro-only (ESM) fixes and universe packages, FIPS builds and the FIPS-updates channel, kernel modules against the `linux` source while headers, `linux-libc-dev` and `linux-tools-common` get no findings | A release without advisories: not checked |
| Alpine | `alpine/` | `-rN` revisions, per-release fixes, `_alpha` pre-releases | A release without advisories, no distro qualifier: not checked; other apk distributions: unsupported |
| Rocky Linux | `rocky/` | Source-package matching, `el9_4` z-stream fixes, epochs (agent and Syft forms, and a missing epoch), Rocky 8 and 9 | A release without advisories: not checked |
| AlmaLinux | `alma/` | Binary-package records without CVE ids, minor releases on the major stream | A release without advisories: not checked |
| Red Hat | `redhat/` | `el9_4` fixes, EUS records kept out of the main stream, RHEL 10 minor-release streams, Syft's namespace and epoch, `kernel-core` matched while `kernel-devel` (listed in the advisory) gets no findings | A RHEL 10 stream without advisories: not checked; CentOS: unsupported |
| SUSE, including LTSS | `suse/` | Source-package matching, Basesystem fixes, LTSS-only fixes, SLES for SAP | A service pack without advisories, an unreadable VERSION_ID: not checked |
| openSUSE Leap | `opensuse/` | Leap entries of SUSE records, per-release fixes | A Leap release without advisories: not checked; Tumbleweed: unsupported |
| Amazon Linux 2 and 2023 | `amazon/` | Real `updateinfo` read through the repository mirrors, epochs, AL2 extras (kernel-5.10) limited to their version line | Amazon Linux 1: unsupported |

Known limits the corpus documents: RHEL hosts on an EUS minor release are
matched against the main stream; from a FIPS build's version alone the
matcher cannot tell the certified FIPS channel from FIPS-updates and follows
FIPS-updates; a Debian or rpm version reported without its epoch sorts below
every fix with one.

