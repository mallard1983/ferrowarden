//! The rules of the policy, one at a time, against a valid project that each
//! case changes in one way. The values that stand for secrets are random per
//! case, and no assertion prints a value of the project.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::*;
use crate::install::fsx::fill_random;

/// A real render of a project that uses every key the policy allows (made
/// with Docker Compose 5.8.1; the host paths are the ones of the container
/// it ran in).
const SAMPLE: &str = include_str!("sample.json");

const IMG: &str =
    "nginx:1.27@sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// A random value for a secret, as hex.
fn random_secret() -> String {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes).unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A host whose answers the case sets.
#[derive(Default)]
struct FakeHost {
    facts: BTreeMap<String, BindFacts>,
    refuse: BTreeMap<String, &'static str>,
    run_user: Option<u32>,
}

impl Host for FakeHost {
    fn bind(&self, source: &str, _read_only: bool) -> Result<BindFacts, Refusal> {
        if let Some(code) = self.refuse.get(source) {
            return Err(Refusal(code));
        }
        Ok(self.facts.get(source).copied().unwrap_or(BindFacts {
            covers_input: false,
            readable_by_run_user: false,
        }))
    }

    fn is_run_user(&self, uid: u32) -> bool {
        self.run_user == Some(uid)
    }
}

/// One case: the project, the inputs and the host.
struct T {
    project: &'static str,
    p: Value,
    /// The secret that is in the protected env file of this case.
    secret: String,
    secrets: Vec<Zeroizing<String>>,
    all_hold: bool,
    known_holders: BTreeSet<String>,
    held_volumes: BTreeSet<String>,
    default_logging: &'static str,
    files: BTreeMap<String, bool>,
    host: FakeHost,
}

impl T {
    fn new() -> T {
        let secret = random_secret();
        T {
            project: "app",
            p: json!({
                "name": "app",
                "services": {
                    "web": {
                        "image": IMG,
                        "command": ["run", "--port", "80"],
                        "environment": {"A": "1"},
                        "networks": {"default": null},
                        "ports": [
                            {"mode": "ingress", "target": 80, "published": "8080", "protocol": "tcp"}
                        ],
                        "volumes": [
                            {"type": "volume", "source": "data", "target": "/data", "volume": {}},
                            {"type": "bind", "source": "/srv/app/conf", "target": "/conf",
                             "read_only": true, "bind": {}}
                        ],
                        "secrets": [{"source": "s1", "target": "/run/secrets/s1"}],
                        "configs": [{"source": "c1"}]
                    },
                    "db": {"image": IMG, "networks": {"default": null}}
                },
                "volumes": {"data": {"name": "app_data"}},
                "networks": {"default": {"name": "app_default", "ipam": {}}},
                "secrets": {"s1": {"name": "app_s1", "file": "/srv/app/s.txt"}},
                "configs": {"c1": {"name": "app_c1", "content": "hello"}}
            }),
            secrets: vec![Zeroizing::new(secret.clone())],
            secret,
            all_hold: false,
            known_holders: BTreeSet::new(),
            held_volumes: BTreeSet::new(),
            default_logging: "json-file",
            files: BTreeMap::from([
                ("/srv/app/s.txt".to_string(), false),
                ("/srv/app/p.txt".to_string(), true),
            ]),
            host: FakeHost::default(),
        }
    }

    fn run(&self) -> Result<Verdict, Refusal> {
        let inputs = Inputs {
            project: self.project,
            secrets: &self.secrets,
            all_hold: self.all_hold,
            known_holders: &self.known_holders,
            held_volumes: &self.held_volumes,
            default_logging: self.default_logging,
            files: &self.files,
        };
        check(&self.p, &inputs, &self.host)
    }

    /// Sets `key` of the object at `parent` (a JSON pointer).
    fn put(&mut self, parent: &str, key: &str, value: Value) {
        self.p
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(key.to_string(), value);
    }

    fn del(&mut self, parent: &str, key: &str) {
        self.p
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(key);
    }

    fn web(&mut self, key: &str, value: Value) {
        self.put("/services/web", key, value);
    }

    /// Makes `web` hold the secret, as a URL in its environment.
    fn hold(&mut self) {
        let url = format!("https://user:{}@host.example/path", self.secret);
        self.put("/services/web/environment", "URL", json!(url));
    }

    fn bind(&mut self, source: &str, read_only: bool) {
        self.p["services"]["web"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "bind", "source": source, "target": "/x",
                         "read_only": read_only, "bind": {}}));
    }

    fn facts(&mut self, source: &str, covers_input: bool, readable_by_run_user: bool) {
        self.host.facts.insert(
            source.to_string(),
            BindFacts {
                covers_input,
                readable_by_run_user,
            },
        );
    }
}

struct Case {
    name: &'static str,
    /// The reason code, or none when the project is accepted.
    want: Option<&'static str>,
    edit: fn(&mut T),
}

fn case(name: &'static str, want: Option<&'static str>, edit: fn(&mut T)) -> Case {
    Case { name, want, edit }
}

fn cases() -> Vec<Case> {
    use reason::*;
    vec![
        // What is accepted.
        case("the base project", None, |_| {}),
        case("x- key at the top", None, |t| {
            t.put("", "x-extra", json!({"anchor": "value"}))
        }),
        case("image with a registry port", None, |t| {
            t.p["services"]["db"]["image"] = json!(format!(
                "registry.example:5000/team/app:1.2@sha256:{}",
                "ab".repeat(32)
            ))
        }),
        case("image without a tag", None, |t| {
            t.p["services"]["db"]["image"] =
                json!(format!("postgres@sha256:{}", "0123456789abcdef".repeat(4)))
        }),
        case("pull_policy always", None, |t| {
            t.web("pull_policy", json!("always"))
        }),
        case("pull_policy missing", None, |t| {
            t.web("pull_policy", json!("missing"))
        }),
        case("pull_policy if_not_present", None, |t| {
            t.web("pull_policy", json!("if_not_present"))
        }),
        case("pull_policy never", None, |t| {
            t.web("pull_policy", json!("never"))
        }),
        case("network_mode none", None, |t| {
            t.del("/services/web", "networks");
            t.web("network_mode", json!("none"));
        }),
        case("network_mode bridge", None, |t| {
            t.del("/services/web", "networks");
            t.web("network_mode", json!("bridge"));
        }),
        case("null keys and privileged false are absent", None, |t| {
            t.web("privileged", json!(false));
            t.web("cap_add", Value::Null);
            t.web("build", Value::Null);
            t.web("env_file", Value::Null);
        }),
        case("security_opt no-new-privileges", None, |t| {
            t.web("security_opt", json!(["no-new-privileges:true"]))
        }),
        case("security_opt no-new-privileges bare", None, |t| {
            t.web("security_opt", json!(["no-new-privileges"]))
        }),
        case("sysctl in net.", None, |t| {
            t.web("sysctls", json!({"net.core.somaxconn": "1024"}))
        }),
        case("logging json-file with options", None, |t| {
            t.web(
                "logging",
                json!({"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}),
            )
        }),
        case("logging none", None, |t| {
            t.web("logging", json!({"driver": "none"}))
        }),
        case("container_name that is plain", None, |t| {
            t.web("container_name", json!("webby"))
        }),
        case("anonymous volume", None, |t| {
            t.p["services"]["web"]["volumes"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type": "volume", "target": "/anon", "volume": {}}))
        }),
        case("tmpfs mount", None, |t| {
            t.p["services"]["web"]["volumes"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type": "tmpfs", "target": "/t", "tmpfs": {"size": "1000", "mode": 493}}))
        }),
        case("volume with subpath and nocopy", None, |t| {
            t.p["services"]["web"]["volumes"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type": "volume", "source": "data", "target": "/d2",
                             "volume": {"nocopy": true, "subpath": "sub"}}))
        }),
        case("bind with create_host_path and selinux", None, |t| {
            t.p["services"]["web"]["volumes"]
                .as_array_mut()
                .unwrap()
                .push(
                    json!({"type": "bind", "source": "/srv/app/d", "target": "/d",
                             "bind": {"create_host_path": false, "selinux": "z"}}),
                )
        }),
        case("writable bind of a plain path, no secret", None, |t| {
            t.bind("/srv/app/data", false)
        }),
        case("read-only bind of an input", None, |t| {
            t.bind("/srv/app/inputs", true);
            t.facts("/srv/app/inputs", true, false);
        }),
        case("holder with a read-only bind nobody reads", None, |t| {
            t.hold();
            t.bind("/srv/app/ro", true);
        }),
        case("external network", None, |t| {
            t.put(
                "/networks",
                "ext",
                json!({"name": "shared", "ipam": {}, "external": true}),
            )
        }),
        case("network with subnet", None, |t| {
            t.put(
                "/networks",
                "inner",
                json!({"name": "app_inner", "driver": "bridge", "internal": true,
                       "ipam": {"driver": "default", "config": [{"subnet": "10.9.0.0/24",
                       "gateway": "10.9.0.1", "ip_range": "10.9.0.0/25",
                       "aux_addresses": {"h": "10.9.0.9"}}]}}),
            )
        }),
        case("volume with external false and driver local", None, |t| {
            t.put(
                "/volumes",
                "other",
                json!({"name": "app_other", "driver": "local", "external": false,
                       "labels": {"a": "b"}}),
            )
        }),
        case("config from a registered file", None, |t| {
            t.put(
                "/configs",
                "c2",
                json!({"name": "app_c2", "file": "/srv/app/s.txt"}),
            )
        }),
        case(
            "secret of a protected file in a project whose service holds it",
            None,
            |t| {
                t.put(
                    "/secrets",
                    "s2",
                    json!({"name": "app_s2", "file": "/srv/app/p.txt"}),
                );
                t.web("secrets", json!([{"source": "s2"}]));
            },
        ),
        // The top level.
        case("unknown top-level key", Some(TOP_KEY), |t| {
            t.put("", "include", json!([]))
        }),
        case("name that is another project's", Some(PROJECT_NAME), |t| {
            t.p["name"] = json!("other")
        }),
        case("no name", Some(PROJECT_NAME), |t| t.del("", "name")),
        case("no services key", Some(NO_SERVICES), |t| {
            t.del("", "services")
        }),
        case("no services", Some(NO_SERVICES), |t| {
            t.p["services"] = json!({})
        }),
        case(
            "top level that is not an object",
            Some(BAD_TOP_LEVEL),
            |t| t.p = json!([]),
        ),
        case("secret in an x- key", Some(SECRET_IN_TOP_LEVEL), |t| {
            let s = t.secret.clone();
            t.put("", "x-extra", json!({ "k": [s] }))
        }),
        case(
            "secret in the name of an x- key's value",
            Some(SECRET_IN_TOP_LEVEL),
            |t| {
                let s = t.secret.clone();
                t.put("", "x-extra", json!({ s: "v" }))
            },
        ),
        // Services.
        case("unknown service key", Some(SERVICE_KEY), |t| {
            t.web("zz_unknown", json!(1))
        }),
        case("x- key in a service", Some(SERVICE_KEY), |t| {
            t.web("x-extra", json!(1))
        }),
        case("service name with a slash", Some(SERVICE_NAME), |t| {
            let v = t.p["services"]["db"].clone();
            t.put("/services", "a/b", v)
        }),
        case("service that is not an object", Some(BAD_VALUE), |t| {
            t.p["services"]["db"] = json!("x")
        }),
        case("build", Some(BUILD_REFUSED), |t| {
            t.web("build", json!({"context": "."}))
        }),
        case("provider", Some(PROVIDER_REFUSED), |t| {
            t.web("provider", json!({"type": "x"}))
        }),
        case("privileged true", Some(PRIVILEGED), |t| {
            t.web("privileged", json!(true))
        }),
        case("cap_add", Some(CAPABILITIES), |t| {
            t.web("cap_add", json!(["NET_ADMIN"]))
        }),
        case("devices", Some(DEVICE), |t| {
            t.web("devices", json!(["/dev/fuse"]))
        }),
        case("gpus", Some(DEVICE), |t| t.web("gpus", json!("all"))),
        case("device_cgroup_rules", Some(DEVICE), |t| {
            t.web("device_cgroup_rules", json!(["c 1:3 mr"]))
        }),
        case("pid", Some(NAMESPACE_SHARED), |t| {
            t.web("pid", json!("host"))
        }),
        case("ipc", Some(NAMESPACE_SHARED), |t| {
            t.web("ipc", json!("service:db"))
        }),
        case("uts", Some(NAMESPACE_SHARED), |t| {
            t.web("uts", json!("host"))
        }),
        case("userns_mode", Some(NAMESPACE_SHARED), |t| {
            t.web("userns_mode", json!("host"))
        }),
        case("cgroup", Some(NAMESPACE_SHARED), |t| {
            t.web("cgroup", json!("host"))
        }),
        case("cgroup_parent", Some(NAMESPACE_SHARED), |t| {
            t.web("cgroup_parent", json!("x"))
        }),
        case("network_mode host", Some(NAMESPACE_SHARED), |t| {
            t.del("/services/web", "networks");
            t.web("network_mode", json!("host"));
        }),
        case("network_mode service:", Some(NAMESPACE_SHARED), |t| {
            t.del("/services/web", "networks");
            t.web("network_mode", json!("service:db"));
        }),
        case("network_mode container:", Some(NAMESPACE_SHARED), |t| {
            t.del("/services/web", "networks");
            t.web("network_mode", json!("container:abc"));
        }),
        case(
            "network_mode of some other network",
            Some("bad_network_mode"),
            |t| {
                t.del("/services/web", "networks");
                t.web("network_mode", json!("somenet"));
            },
        ),
        case("volumes_from", Some(VOLUMES_FROM), |t| {
            t.web("volumes_from", json!(["db"]))
        }),
        case("post_start", Some(HOOKS_REFUSED), |t| {
            t.web("post_start", json!([{"command": "x"}]))
        }),
        case("pre_stop", Some(HOOKS_REFUSED), |t| {
            t.web("pre_stop", json!([{"command": "x"}]))
        }),
        case("runtime", Some(RUNTIME_REFUSED), |t| {
            t.web("runtime", json!("runc"))
        }),
        case("use_api_socket", Some(API_SOCKET), |t| {
            t.web("use_api_socket", json!(true))
        }),
        case("env_file left in the render", Some(ENV_FILE_REFUSED), |t| {
            t.web("env_file", json!([".env"]))
        }),
        case("label_file", Some(LABEL_FILE_REFUSED), |t| {
            t.web("label_file", json!(["l"]))
        }),
        case("extends", Some(EXTENDS_REFUSED), |t| {
            t.web("extends", json!({"service": "x"}))
        }),
        case("develop", Some(DEVELOP_REFUSED), |t| {
            t.web("develop", json!({"watch": []}))
        }),
        case("group_add", Some(GROUP_ADD), |t| {
            t.web("group_add", json!(["docker"]))
        }),
        case("links", Some(LINKS_REFUSED), |t| {
            t.web("links", json!(["db"]))
        }),
        case("external_links", Some(LINKS_REFUSED), |t| {
            t.web("external_links", json!(["x"]))
        }),
        case("credential_spec", Some(CREDENTIAL_SPEC), |t| {
            t.web("credential_spec", json!({"file": "x"}))
        }),
        case("models", Some(MODELS_REFUSED), |t| {
            t.web("models", json!(["m"]))
        }),
        case("image with a tag only", Some(IMAGE_NOT_PINNED), |t| {
            t.p["services"]["db"]["image"] = json!("nginx:1.27")
        }),
        case("image with upper-case hex", Some(IMAGE_NOT_PINNED), |t| {
            t.p["services"]["db"]["image"] = json!(format!("nginx@sha256:{}", "AB".repeat(32)))
        }),
        case("image with a short digest", Some(IMAGE_NOT_PINNED), |t| {
            t.p["services"]["db"]["image"] = json!("nginx@sha256:abcd")
        }),
        case("image with sha512", Some(IMAGE_NOT_PINNED), |t| {
            t.p["services"]["db"]["image"] = json!(format!("nginx@sha512:{}", "ab".repeat(32)))
        }),
        case(
            "image with interpolation left",
            Some(IMAGE_NOT_PINNED),
            |t| {
                t.p["services"]["db"]["image"] =
                    json!(format!("${{REPO}}@sha256:{}", "ab".repeat(32)))
            },
        ),
        case("image missing", Some(IMAGE_NOT_PINNED), |t| {
            t.del("/services/db", "image")
        }),
        case("pull_policy build", Some(PULL_POLICY), |t| {
            t.web("pull_policy", json!("build"))
        }),
        case("pull_policy daily", Some(PULL_POLICY), |t| {
            t.web("pull_policy", json!("daily"))
        }),
        case("security_opt seccomp", Some(SECURITY_OPT), |t| {
            t.web("security_opt", json!(["seccomp:unconfined"]))
        }),
        case(
            "security_opt no-new-privileges false",
            Some(SECURITY_OPT),
            |t| t.web("security_opt", json!(["no-new-privileges:false"])),
        ),
        case("sysctl outside net.", Some(SYSCTL), |t| {
            t.web("sysctls", json!({"kernel.shmmax": "1"}))
        }),
        case("logging driver syslog", Some(LOGGING_DRIVER), |t| {
            t.web("logging", json!({"driver": "syslog"}))
        }),
        case("logging option syslog-address", Some(LOGGING_OPTION), |t| {
            t.web(
                "logging",
                json!({"driver": "json-file", "options": {"syslog-address": "x"}}),
            )
        }),
        case("deploy placement with content", Some(DEPLOY_KEY), |t| {
            t.web("deploy", json!({"placement": {"constraints": ["x"]}}))
        }),
        case("deploy with endpoint_mode", Some(DEPLOY_KEY), |t| {
            t.web("deploy", json!({"endpoint_mode": "vip"}))
        }),
        case("deploy with a device reservation", Some(DEVICE), |t| {
            t.web(
                "deploy",
                json!({"resources": {"reservations": {"devices": [{"capabilities": ["gpu"]}]}}}),
            )
        }),
        case("deploy with generic_resources", Some(DEVICE), |t| {
            t.web(
                "deploy",
                json!({"resources": {"reservations": {"generic_resources": []}}}),
            )
        }),
        case("container_name with vault", Some(CONTAINER_NAME), |t| {
            t.web("container_name", json!("my-vault-ui"))
        }),
        case(
            "container_name with ferrowarden, mixed case",
            Some(CONTAINER_NAME),
            |t| t.web("container_name", json!("FerroWarden")),
        ),
        case("container_name with bao", Some(CONTAINER_NAME), |t| {
            t.web("container_name", json!("xbaoz"))
        }),
        case(
            "container_name with vaultwarden",
            Some(CONTAINER_NAME),
            |t| t.web("container_name", json!("vaultwarden")),
        ),
        case("container_name with openbao", Some(CONTAINER_NAME), |t| {
            t.web("container_name", json!("openbao-2"))
        }),
        case("port with a target of 0", Some("bad_ports"), |t| {
            t.web("ports", json!([{"target": 0}]))
        }),
        case("port with a bad protocol", Some("bad_ports"), |t| {
            t.web("ports", json!([{"target": 80, "protocol": "icmp"}]))
        }),
        case(
            "environment with a nested object",
            Some("bad_environment"),
            |t| t.web("environment", json!({"A": {"b": 1}})),
        ),
        case("restart with a bad value", Some("bad_restart"), |t| {
            t.web("restart", json!("sometimes"))
        }),
        case(
            "depends_on with a bad condition",
            Some("bad_depends_on"),
            |t| {
                t.web(
                    "depends_on",
                    json!({"db": {"condition": "service_dreaming"}}),
                )
            },
        ),
        case(
            "service network that is not declared",
            Some(NETWORK_UNDECLARED),
            |t| t.web("networks", json!({"nowhere": null})),
        ),
        case(
            "service network with driver options",
            Some(NETWORK_KEY),
            |t| t.web("networks", json!({"default": {"driver_opts": {"a": "b"}}})),
        ),
        // Mounts.
        case("mount of type image", Some(MOUNT_TYPE), |t| {
            t.p["services"]["web"]["volumes"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type": "image", "source": "x", "target": "/i"}))
        }),
        case("mount of type npipe", Some(MOUNT_TYPE), |t| {
            t.p["services"]["web"]["volumes"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type": "npipe", "source": "x", "target": "/i"}))
        }),
        case("mount with an unknown key", Some(MOUNT_KEY), |t| {
            t.p["services"]["web"]["volumes"][1]["consistency"] = json!("cached")
        }),
        case("bind with propagation", Some(MOUNT_PROPAGATION), |t| {
            t.p["services"]["web"]["volumes"][1]["bind"] = json!({"propagation": "rshared"})
        }),
        case("bind with an unknown option", Some(MOUNT_KEY), |t| {
            t.p["services"]["web"]["volumes"][1]["bind"] = json!({"zz": true})
        }),
        case("bind with the options of a volume", Some(MOUNT_KEY), |t| {
            t.p["services"]["web"]["volumes"][1]["volume"] = json!({})
        }),
        case("bind with a relative source", Some(MOUNT_SOURCE), |t| {
            t.bind("data", true)
        }),
        case("bind with a dot-dot source", Some(MOUNT_SOURCE), |t| {
            t.bind("/srv/app/../../etc", true)
        }),
        case("bind with a double slash", Some(MOUNT_SOURCE), |t| {
            t.bind("/srv//app", true)
        }),
        case("bind with a trailing slash", Some(MOUNT_SOURCE), |t| {
            t.bind("/srv/app/", true)
        }),
        case("bind with a dot part", Some(MOUNT_SOURCE), |t| {
            t.bind("/srv/./app", true)
        }),
        case("bind without a source", Some(MOUNT_SOURCE), |t| {
            t.p["services"]["web"]["volumes"][1]
                .as_object_mut()
                .unwrap()
                .remove("source");
        }),
        case(
            "volume that is not declared",
            Some(VOLUME_UNDECLARED),
            |t| t.p["services"]["web"]["volumes"][0]["source"] = json!("elsewhere"),
        ),
        case(
            "bind of an input, writable",
            Some(MOUNT_COVERS_INPUT),
            |t| {
                t.bind("/srv/app/inputs", false);
                t.facts("/srv/app/inputs", true, false);
            },
        ),
        case(
            "writable bind in a service that holds a secret",
            Some(MOUNT_WRITABLE_BY_SECRET_HOLDER),
            |t| {
                t.hold();
                t.bind("/srv/app/data", false);
            },
        ),
        case(
            "readable bind in a service that holds a secret",
            Some(MOUNT_READABLE_BY_RUN_USER),
            |t| {
                t.hold();
                t.bind("/srv/app/shared", true);
                t.facts("/srv/app/shared", false, true);
            },
        ),
        case("host refuses a bind", Some("bind_root"), |t| {
            t.host.refuse.insert("/srv/app/conf".into(), "bind_root");
        }),
        // Top-level volumes.
        case(
            "volume with a name of another project",
            Some(VOLUME_NAME),
            |t| t.p["volumes"]["data"]["name"] = json!("other_data"),
        ),
        case("volume without a name", Some(VOLUME_NAME), |t| {
            t.p["volumes"]["data"] = json!({})
        }),
        case("external volume", Some(VOLUME_EXTERNAL), |t| {
            t.p["volumes"]["data"]["external"] = json!(true)
        }),
        case("volume with another driver", Some(VOLUME_DRIVER), |t| {
            t.p["volumes"]["data"]["driver"] = json!("nfs")
        }),
        case("volume with driver options", Some(VOLUME_DRIVER), |t| {
            t.p["volumes"]["data"]["driver_opts"] =
                json!({"type": "none", "o": "bind", "device": "/etc"})
        }),
        case(
            "volume with an empty driver_opts",
            Some(VOLUME_DRIVER),
            |t| t.p["volumes"]["data"]["driver_opts"] = json!({}),
        ),
        case("volume with an unknown key", Some(VOLUME_KEY), |t| {
            t.p["volumes"]["data"]["zz"] = json!(1)
        }),
        // Top-level networks.
        case(
            "network with the overlay driver",
            Some(NETWORK_DRIVER),
            |t| t.p["networks"]["default"]["driver"] = json!("overlay"),
        ),
        case("network with driver options", Some(NETWORK_DRIVER), |t| {
            t.p["networks"]["default"]["driver_opts"] = json!({"a": "b"})
        }),
        case("network with an unknown key", Some(NETWORK_KEY), |t| {
            t.p["networks"]["default"]["zz"] = json!(1)
        }),
        case(
            "network with another ipam driver",
            Some(NETWORK_IPAM),
            |t| t.p["networks"]["default"]["ipam"] = json!({"driver": "other"}),
        ),
        case("network with ipam options", Some(NETWORK_IPAM), |t| {
            t.p["networks"]["default"]["ipam"] = json!({"options": {"a": "b"}})
        }),
        case("network called host", Some(NETWORK_NAME), |t| {
            t.put("/networks", "h", json!({"name": "host", "external": true}))
        }),
        case("network by its id", Some(NETWORK_NAME), |t| {
            let id = "0a1b2c3d4e5f".repeat(5) + "0a1b";
            t.put("/networks", "h", json!({"name": id, "external": true}))
        }),
        case("network by a short id", Some(NETWORK_NAME), |t| {
            t.put(
                "/networks",
                "h",
                json!({"name": "0a1b2c3d4e5f", "external": true}),
            )
        }),
        case("network with a name like a word in hex", None, |t| {
            t.put(
                "/networks",
                "h",
                json!({"name": "facade", "external": true}),
            )
        }),
        case("network called container:x", Some(NETWORK_NAME), |t| {
            t.put(
                "/networks",
                "h",
                json!({"name": "container:abc", "external": true}),
            )
        }),
        // Top-level secrets and configs.
        case(
            "secret of a file that is not registered",
            Some(FILE_NOT_REGISTERED),
            |t| t.p["secrets"]["s1"]["file"] = json!("/srv/app/other.txt"),
        ),
        case(
            "config of a file that is not registered",
            Some(FILE_NOT_REGISTERED),
            |t| t.put("/configs", "c2", json!({"name": "app_c2", "file": "/nope"})),
        ),
        case("secret from the environment", Some(ENV_SOURCED), |t| {
            t.put(
                "/secrets",
                "s2",
                json!({"name": "app_s2", "environment": "HOME"}),
            )
        }),
        case("config from the environment", Some(ENV_SOURCED), |t| {
            t.put(
                "/configs",
                "c2",
                json!({"name": "app_c2", "environment": "HOME"}),
            )
        }),
        case("external secret", Some(SECRET_EXTERNAL), |t| {
            t.put("/secrets", "s2", json!({"name": "x", "external": true}))
        }),
        case("secret with a driver", Some(SECRET_DRIVER), |t| {
            t.p["secrets"]["s1"]["driver"] = json!("d")
        }),
        case("config with a template driver", Some(SECRET_DRIVER), |t| {
            t.p["configs"]["c1"]["template_driver"] = json!("golang")
        }),
        case("secret with content", Some(SECRET_KEY), |t| {
            t.put("/secrets", "s2", json!({"name": "app_s2", "content": "x"}))
        }),
        case("config with file and content", Some(SECRET_KEY), |t| {
            t.p["configs"]["c1"]["file"] = json!("/srv/app/s.txt")
        }),
        case("secret with neither", Some(SECRET_KEY), |t| {
            t.put("/secrets", "s2", json!({"name": "app_s2"}))
        }),
        case("secret with an unknown key", Some(SECRET_KEY), |t| {
            t.p["secrets"]["s1"]["zz"] = json!(1)
        }),
        case(
            "service secret that is not declared",
            Some(SECRET_UNDECLARED),
            |t| t.web("secrets", json!([{"source": "nope"}])),
        ),
        case(
            "service config that is not declared",
            Some(CONFIG_UNDECLARED),
            |t| t.web("configs", json!([{"source": "nope"}])),
        ),
        case(
            "service secret with an unknown key",
            Some("bad_secrets"),
            |t| t.web("secrets", json!([{"source": "s1", "zz": 1}])),
        ),
        // Values of a secret in the places other programs read.
        case("secret in a service name", Some(SECRET_IN_NAME), |t| {
            let name = format!("svc{}", t.secret);
            let v = t.p["services"]["db"].clone();
            t.put("/services", &name, v);
        }),
        case("secret in container_name", Some(SECRET_IN_NAME), |t| {
            let n = format!("c{}", t.secret);
            t.web("container_name", json!(n));
        }),
        case("secret in hostname", Some(SECRET_IN_NAME), |t| {
            let n = format!("h{}", t.secret);
            t.web("hostname", json!(n));
        }),
        case("secret in domainname", Some(SECRET_IN_NAME), |t| {
            let n = format!("{}.example", t.secret);
            t.web("domainname", json!(n));
        }),
        case("secret in an image reference", Some(SECRET_IN_NAME), |t| {
            let n = format!("{}/x@sha256:{}", t.secret, "ab".repeat(32));
            t.p["services"]["db"]["image"] = json!(n);
        }),
        case("secret in a published port", Some(SECRET_IN_NAME), |t| {
            let s = t.secret.clone();
            t.web("ports", json!([{"target": 80, "name": s}]));
        }),
        case("secret in a label key", Some(SECRET_IN_NAME), |t| {
            let s = t.secret.clone();
            t.web("labels", json!({ s: "v" }));
        }),
        case(
            "secret in a label key of deploy",
            Some(SECRET_IN_NAME),
            |t| {
                let s = t.secret.clone();
                t.web("deploy", json!({"labels": { s: "v" }}));
            },
        ),
        case("secret in a network alias", Some(SECRET_IN_NAME), |t| {
            let s = t.secret.clone();
            t.web("networks", json!({"default": {"aliases": [s]}}));
        }),
        case("secret in a volume key", Some(SECRET_IN_NAME), |t| {
            let key = format!("v{}", t.secret);
            let name = format!("app_{key}");
            t.put("/volumes", &key, json!({ "name": name }));
        }),
        case("secret in a network key", Some(SECRET_IN_NAME), |t| {
            let key = format!("n{}", t.secret);
            t.put("/networks", &key, json!({}));
        }),
        case("secret in a network name", Some(SECRET_IN_NAME), |t| {
            let name = format!("n{}", t.secret);
            t.put("/networks", "ext", json!({"name": name, "external": true}));
        }),
        case("secret in a secret key", Some(SECRET_IN_NAME), |t| {
            let key = format!("k{}", t.secret);
            t.put("/secrets", &key, json!({"file": "/srv/app/s.txt"}));
        }),
        case("secret in a config name", Some(SECRET_IN_NAME), |t| {
            let name = format!("n{}", t.secret);
            t.put("/configs", "c2", json!({"name": name, "content": "x"}));
        }),
        case("secret in a volume label", Some(SECRET_IN_TOP_LEVEL), |t| {
            let s = t.secret.clone();
            t.p["volumes"]["data"]["labels"] = json!({"k": s});
        }),
        case(
            "secret in a network label",
            Some(SECRET_IN_TOP_LEVEL),
            |t| {
                let s = t.secret.clone();
                t.p["networks"]["default"]["labels"] = json!({"k": s});
            },
        ),
        case(
            "secret in a config's file path",
            Some(SECRET_IN_TOP_LEVEL),
            |t| {
                let p = format!("/srv/app/{}", t.secret);
                t.files.insert(p.clone(), false);
                t.put("/configs", "c2", json!({"name": "app_c2", "file": p}));
            },
        ),
    ]
}

#[test]
fn every_case_gets_its_reason() {
    let cases = cases();
    assert!(cases.len() >= 60);
    for c in cases {
        let mut t = T::new();
        (c.edit)(&mut t);
        let got = t.run();
        let ok = match (&got, c.want) {
            (Ok(_), None) => true,
            (Err(Refusal(code)), Some(want)) => *code == want,
            _ => false,
        };
        assert!(
            ok,
            "case {:?}: wanted {:?}, got {:?}",
            c.name,
            c.want,
            got.as_ref().map(|_| ()).map_err(|r| r.0)
        );
    }
}

fn sample_t() -> T {
    let mut t = T::new();
    t.project = "demo";
    t.p = serde_json::from_str(SAMPLE).unwrap();
    t.files = BTreeMap::from([("/w/c.txt".into(), false), ("/w/s.txt".into(), false)]);
    t
}

#[test]
fn a_real_render_with_every_allowed_key_is_accepted() {
    let t = sample_t();
    let v = t.run().unwrap();
    assert!(v.holders.is_empty());
    assert_eq!(v.volumes, ["demo_v1"]);
    assert_eq!(v.binds.len(), 3);
}

#[test]
fn the_real_render_uses_every_allowed_key() {
    let mut t = sample_t();
    // The one allowed key that the sample's `deploy.replicas` leaves out.
    t.p["services"]["web"]["scale"] = json!(1);
    t.run().unwrap();
    let mut seen = BTreeSet::new();
    for s in t.p["services"].as_object().unwrap().values() {
        seen.extend(s.as_object().unwrap().keys().cloned());
    }
    for key in service::ALLOWED {
        assert!(seen.contains(*key), "the sample lacks the key {key}");
    }
}

#[test]
fn every_allowed_key_refuses_a_value_of_the_wrong_shape() {
    for key in service::ALLOWED {
        let mut t = T::new();
        t.web(key, json!([[["x"]]]));
        assert!(t.run().is_err(), "key {key} accepted a nested list");
        let mut t = T::new();
        t.web(key, json!({"zz_unknown": [[1]]}));
        assert!(t.run().is_err(), "key {key} accepted an unknown object");
    }
}

#[test]
fn oom_score_adj_may_not_be_negative() {
    for (value, ok) in [
        (0, true),
        (100, true),
        (1000, true),
        (-1, false),
        (1001, false),
    ] {
        let mut t = sample_t();
        t.web("oom_score_adj", json!(value));
        let got = t.run().err().map(|r| r.0);
        if ok {
            assert_eq!(got, None, "{value}");
        } else {
            assert_eq!(got, Some("bad_oom_score_adj"), "{value}");
        }
    }
}

#[test]
fn an_unknown_key_at_every_level_is_refused() {
    use reason::*;
    let levels: &[(&str, &str)] = &[
        ("", TOP_KEY),
        ("/services/web", SERVICE_KEY),
        ("/services/web/healthcheck", BAD_VALUE),
        ("/services/web/logging", BAD_VALUE),
        ("/services/web/deploy", DEPLOY_KEY),
        ("/services/web/deploy/resources", DEPLOY_KEY),
        ("/services/web/deploy/resources/limits", DEPLOY_KEY),
        ("/services/web/deploy/resources/reservations", DEPLOY_KEY),
        ("/services/web/deploy/restart_policy", DEPLOY_KEY),
        ("/services/web/deploy/update_config", DEPLOY_KEY),
        ("/services/web/ports/0", BAD_VALUE),
        ("/services/web/networks/n1", NETWORK_KEY),
        ("/services/web/secrets/1", "bad_secrets"),
        ("/services/web/configs/1", "bad_configs"),
        ("/services/web/ulimits/nofile", BAD_VALUE),
        ("/services/web/depends_on/db", BAD_VALUE),
        ("/services/web/volumes/0", MOUNT_KEY),
        ("/services/web/volumes/0/bind", MOUNT_KEY),
        ("/services/web/volumes/3/volume", MOUNT_KEY),
        ("/services/web/volumes/6/tmpfs", MOUNT_KEY),
        ("/volumes/v1", VOLUME_KEY),
        ("/networks/n1", NETWORK_KEY),
        ("/networks/n1/ipam", NETWORK_IPAM),
        ("/networks/n1/ipam/config/0", NETWORK_IPAM),
        ("/secrets/s1", SECRET_KEY),
        ("/configs/c1", SECRET_KEY),
    ];
    for (path, want) in levels {
        let mut t = sample_t();
        let target =
            t.p.pointer_mut(path)
                .unwrap_or_else(|| panic!("the sample has no {path}"));
        target
            .as_object_mut()
            .unwrap()
            .insert("zz_unknown".into(), json!(1));
        assert_eq!(t.run().err(), Some(Refusal(want)), "level {path}");
    }
}

#[test]
fn the_verdict_says_what_was_accepted() {
    let t = T::new();
    let v = t.run().unwrap();
    assert!(v.holders.is_empty());
    assert_eq!(
        v.binds,
        [Bind {
            service: "web".into(),
            source: "/srv/app/conf".into(),
            read_only: true
        }]
    );
    assert_eq!(v.volumes, ["app_data"]);
}

#[test]
fn reason_codes_are_short_distinct_and_lower_case() {
    let mut seen = BTreeSet::new();
    for code in reason::ALL {
        assert!(!code.is_empty() && code.len() <= 40);
        assert!(code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        assert!(seen.insert(*code), "duplicate code {code}");
    }
    for (_, code) in shape::BAD {
        assert!(code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    }
    for key in service::ALLOWED {
        assert!(
            shape::BAD.iter().any(|(k, _)| k == key),
            "no code for a wrong value of {key}"
        );
    }
}

// Who holds a secret.

fn holders(t: &T) -> BTreeSet<String> {
    t.run().unwrap().holders
}

fn web_only() -> BTreeSet<String> {
    BTreeSet::from(["web".to_string()])
}

#[test]
fn a_secret_in_a_url_in_the_environment_makes_a_holder() {
    let mut t = T::new();
    t.hold();
    assert_eq!(holders(&t), web_only());
}

#[test]
fn a_secret_in_the_command_makes_a_holder() {
    let mut t = T::new();
    let url = format!("https://u:{}@h/x", t.secret);
    t.web("command", json!(["curl", url]));
    assert_eq!(holders(&t), web_only());
}

#[test]
fn a_secret_in_a_healthcheck_makes_a_holder() {
    let mut t = T::new();
    let url = format!("http://u:{}@localhost/", t.secret);
    t.web("healthcheck", json!({"test": ["CMD", "curl", "-f", url]}));
    assert_eq!(holders(&t), web_only());
}

#[test]
fn a_secret_in_a_config_content_makes_a_holder_and_is_not_refused() {
    let mut t = T::new();
    t.p["configs"]["c1"]["content"] = json!(format!("password={}", t.secret));
    assert_eq!(holders(&t), web_only());
}

#[test]
fn a_secret_in_a_label_value_makes_a_holder() {
    let mut t = T::new();
    let s = t.secret.clone();
    t.web("labels", json!({"traefik.url": s}));
    assert_eq!(holders(&t), web_only());
}

#[test]
fn a_secret_in_a_service_that_has_nothing_to_do_with_the_files_makes_a_holder() {
    let mut t = T::new();
    let s = t.secret.clone();
    t.p["services"]["db"]["environment"] = json!({"K": s});
    assert_eq!(holders(&t), BTreeSet::from(["db".to_string()]));
}

#[test]
fn a_secret_as_a_number_or_a_boolean_text_is_found() {
    let mut t = T::new();
    t.secrets = vec![Zeroizing::new("true".to_string())];
    t.web("init", json!(true));
    assert_eq!(holders(&t), web_only());
    t.secrets = vec![Zeroizing::new("4242".to_string())];
    t.web("init", json!(false));
    t.web("cpu_shares", json!(4242));
    assert_eq!(holders(&t), web_only());
}

#[test]
fn a_secret_that_a_shell_split_cut_at_a_space_is_found() {
    let mut t = T::new();
    let value = format!("{} {}", random_secret(), random_secret());
    let words: Vec<&str> = value.split(' ').collect();
    t.secrets = vec![Zeroizing::new(value.clone())];
    t.web("command", json!(["echo", words[0], words[1]]));
    assert_eq!(holders(&t), web_only());
}

#[test]
fn compose_escape_of_a_dollar_is_undone() {
    // The value of the .env file holds a `$`; Compose prints it as `$$`.
    let mut t = T::new();
    let value = format!("{}${}", random_secret(), random_secret());
    t.secrets = vec![Zeroizing::new(value.clone())];
    t.web("command", json!(["echo", value.replace('$', "$$")]));
    assert_eq!(holders(&t), web_only());

    // The text as it is, with its two dollars, is compared too.
    let mut t = T::new();
    let value = format!("{}$${}", random_secret(), random_secret());
    t.secrets = vec![Zeroizing::new(value.clone())];
    t.web("command", json!(["echo", value]));
    assert_eq!(holders(&t), web_only());

    // A value without a dollar next to an escaped one is not a match.
    let mut t = T::new();
    t.secrets = vec![Zeroizing::new(format!("{}$x", random_secret()))];
    t.web("command", json!(["echo", "a$$x"]));
    assert!(holders(&t).is_empty());
}

#[test]
fn an_escaped_dollar_in_a_name_is_found_too() {
    let mut t = T::new();
    let value = format!("{}${}", random_secret(), random_secret());
    t.secrets = vec![Zeroizing::new(value.clone())];
    t.web("hostname", json!(format!("h-{}", value.replace('$', "$$"))));
    assert_eq!(t.run().err(), Some(Refusal(reason::SECRET_IN_NAME)));
}

#[test]
fn an_empty_secret_is_ignored() {
    let mut t = T::new();
    t.secrets = vec![Zeroizing::new(String::new())];
    assert!(holders(&t).is_empty());
}

#[test]
fn all_hold_makes_every_service_a_holder() {
    let mut t = T::new();
    t.all_hold = true;
    assert_eq!(
        holders(&t),
        BTreeSet::from(["db".to_string(), "web".to_string()])
    );
}

#[test]
fn an_env_file_holder_is_a_holder() {
    let mut t = T::new();
    t.known_holders.insert("db".into());
    assert_eq!(holders(&t), BTreeSet::from(["db".to_string()]));
}

#[test]
fn a_secret_from_a_protected_file_makes_a_holder() {
    let mut t = T::new();
    t.put(
        "/secrets",
        "s2",
        json!({"name": "app_s2", "file": "/srv/app/p.txt"}),
    );
    t.p["services"]["db"]["secrets"] = json!([{"source": "s2"}]);
    assert_eq!(holders(&t), BTreeSet::from(["db".to_string()]));
}

#[test]
fn a_config_from_a_protected_file_makes_a_holder() {
    let mut t = T::new();
    t.put(
        "/configs",
        "c2",
        json!({"name": "app_c2", "file": "/srv/app/p.txt"}),
    );
    t.p["services"]["db"]["configs"] = json!([{"source": "c2"}]);
    assert_eq!(holders(&t), BTreeSet::from(["db".to_string()]));
}

#[test]
fn a_holder_with_a_writable_bind_is_refused_even_if_nobody_reads_it() {
    let mut t = T::new();
    t.known_holders.insert("web".into());
    t.bind("/srv/app/data", false);
    assert_eq!(
        t.run().err(),
        Some(Refusal(reason::MOUNT_WRITABLE_BY_SECRET_HOLDER))
    );
}

#[test]
fn a_service_with_no_secret_may_write_a_bind_the_run_user_reads() {
    let mut t = T::new();
    t.bind("/srv/app/shared", false);
    t.facts("/srv/app/shared", false, true);
    t.run().unwrap();
}

#[test]
fn bounds_are_enforced() {
    // 201 services.
    let mut t = T::new();
    for i in 0..200 {
        let v = t.p["services"]["db"].clone();
        t.put("/services", &format!("s{i:03}"), v);
    }
    assert_eq!(t.run().err(), Some(Refusal(reason::TOO_MANY_SERVICES)));

    // 1001 mounts.
    let mut t = T::new();
    for i in 0..1000 {
        t.p["services"]["web"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "volume", "target": format!("/v{i}")}));
    }
    assert_eq!(t.run().err(), Some(Refusal(reason::TOO_MANY_MOUNTS)));

    // A value nested too deep.
    let mut t = T::new();
    let mut deep = json!("x");
    for _ in 0..64 {
        deep = json!([deep]);
    }
    t.put("", "x-deep", deep);
    assert_eq!(t.run().err(), Some(Refusal(reason::TOO_DEEP)));
}

#[test]
fn a_refusal_carries_no_value_of_the_project() {
    // The reason is one of the fixed codes, whatever the project held.
    let mut t = T::new();
    let s = t.secret.clone();
    t.put("", "x-extra", json!({ "k": s }));
    let r = t.run().err().unwrap();
    assert!(!r.0.contains(&t.secret));
    assert!(reason::ALL.contains(&r.0));
}

// Rechecking containers that are running.

#[test]
fn recheck_runs_the_bind_rules_again() {
    let mut t = T::new();
    t.hold();
    t.bind("/srv/app/ro", true);
    let verdict = t.run().unwrap();
    assert_eq!(verdict.holders, web_only());
    recheck(&verdict, &t.host).unwrap();

    // The directory became readable by a run user since.
    t.facts("/srv/app/ro", false, true);
    assert_eq!(
        recheck(&verdict, &t.host),
        Err(Refusal(reason::MOUNT_READABLE_BY_RUN_USER))
    );

    // It now holds an input.
    let mut t2 = T::new();
    t2.bind("/srv/app/w", false);
    let verdict = t2.run().unwrap();
    t2.facts("/srv/app/w", true, false);
    assert_eq!(
        recheck(&verdict, &t2.host),
        Err(Refusal(reason::MOUNT_COVERS_INPUT))
    );

    // The host refuses it outright.
    t2.facts("/srv/app/w", false, false);
    recheck(&verdict, &t2.host).unwrap();
    t2.host.refuse.insert("/srv/app/conf".into(), "bind_gone");
    assert_eq!(recheck(&verdict, &t2.host), Err(Refusal("bind_gone")));
}

#[test]
fn a_verdict_survives_a_round_trip_through_json() {
    let mut t = T::new();
    t.hold();
    let verdict = t.run().unwrap();
    let text = serde_json::to_string(&verdict).unwrap();
    let back: Verdict = serde_json::from_str(&text).unwrap();
    assert_eq!(back, verdict);
    // The stored form holds no value of the project's environment.
    assert!(!text.contains(&t.secret));
}

#[test]
fn a_volume_shared_with_a_holder_makes_a_holder() {
    let names = ["a", "b", "c", "d", "e"].map(String::from);
    let on = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    let services = vec![
        (&names[0], on(&["one"])),
        (&names[1], on(&["one", "two"])),
        (&names[2], on(&["two"])),
        (&names[3], on(&["three"])),
        (&names[4], on(&[])),
    ];
    let mut holders = BTreeSet::from([names[0].clone()]);
    share_by_volume(&mut holders, &services);
    assert_eq!(
        holders.iter().map(String::as_str).collect::<Vec<_>>(),
        ["a", "b", "c"]
    );
    let mut none = BTreeSet::new();
    share_by_volume(&mut none, &services);
    assert!(none.is_empty());
}

#[test]
fn a_volume_a_holder_once_had_makes_a_holder() {
    let mut t = T::new();
    assert!(holders(&t).is_empty());
    t.held_volumes.insert("app_data".into());
    assert_eq!(holders(&t), BTreeSet::from(["web".to_string()]));
    t.held_volumes = BTreeSet::from(["app_other".into()]);
    assert!(holders(&t).is_empty());
    // And the verdict says which to remember.
    t.known_holders.insert("web".into());
    let verdict = t.run().unwrap();
    assert_eq!(verdict.held_volumes, BTreeSet::from(["app_data".into()]));
}

#[test]
fn a_holder_may_not_run_as_a_run_user() {
    let mut t = T::new();
    t.host.run_user = Some(1000);
    for (user, code) in [
        ("1000", Some(reason::USER_IS_RUN_USER)),
        ("1000:0", Some(reason::USER_IS_RUN_USER)),
        ("+1000", Some(reason::USER_IS_RUN_USER)),
        ("01000", Some(reason::USER_IS_RUN_USER)),
        ("-1", Some("bad_user")),
        ("1000x", None),
        ("+", None),
        ("99999999999", Some("bad_user")),
        ("1001:1000", None),
        ("node", None),
        ("", None),
    ] {
        t.p["services"]["db"]["user"] = json!(user);
        // Without a secret it is free to.
        t.known_holders.clear();
        assert!(t.run().is_ok(), "{user}");
        t.known_holders.insert("db".into());
        assert_eq!(t.run().err().map(|r| r.0), code, "{user}");
    }
}

#[test]
fn a_remote_default_logging_driver_must_be_replaced() {
    let mut t = T::new();
    t.default_logging = "syslog";
    let refused = Some(Refusal(reason::LOGGING_DRIVER));
    assert_eq!(t.run().err(), refused);
    for service in ["web", "db"] {
        t.p["services"][service]["logging"] = json!({"options": {"env": "A"}});
    }
    assert_eq!(t.run().err(), refused);
    t.p["services"]["web"]["logging"] = json!({"driver": "local"});
    assert_eq!(t.run().err(), refused);
    t.p["services"]["db"]["logging"] = json!({"driver": "none"});
    assert!(t.run().is_ok());
}

#[test]
fn a_secret_in_the_name_of_an_extension_is_refused() {
    let mut t = T::new();
    let key = format!("x-{}", t.secret);
    t.put("", &key, json!(1));
    assert_eq!(t.run().err(), Some(Refusal(reason::SECRET_IN_TOP_LEVEL)));
}

#[test]
fn an_image_may_come_from_an_ipv6_registry() {
    let digest = IMG.split_once('@').unwrap().1;
    for (name, ok) in [
        ("[::1]:5000/a/b:1", true),
        ("[fd00::2]/a", true),
        ("[::1]", false),
        ("[::1]a/b", false),
        ("[::1]:5000", false),
        ("[::1]/", false),
        ("[x]/a", false),
        ("[::1/a", false),
        ("a[::1]/b", false),
    ] {
        let mut t = T::new();
        t.p["services"]["db"]["image"] = json!(format!("{name}@{digest}"));
        let want = (!ok).then_some(Refusal(reason::IMAGE_NOT_PINNED));
        assert_eq!(t.run().err(), want, "{name}");
    }
}

/// A record of 0.5.0 has two more members in its verdict; it is still read.
#[test]
fn a_verdict_of_0_5_0_is_still_read() {
    let old = serde_json::json!({
        "services": ["db", "web"],
        "holders": ["db"],
        "binds": [],
        "handed": ["/srv/app/s.txt"],
        "volumes": ["app_data"],
        "held_volumes": ["app_data"],
    });
    let v: Verdict = serde_json::from_value(old).unwrap();
    assert_eq!(v.holders, BTreeSet::from(["db".to_string()]));
    assert_eq!(v.volumes, ["app_data"]);
}
