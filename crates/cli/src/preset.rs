use credshim_core::dummy;

pub struct Preset {
    pub name: &'static str,
    host: &'static str,
    extra_hosts: &'static [&'static str],
    dummy_prefix: &'static str,
    inject: &'static str,
    allow_methods: &'static str,
    allow_paths: &'static str,
    env: &'static str,
    base_url_prefix: &'static str,
}

pub const GITHUB_DUMMY_PREFIX: &str = "github_pat_credshim_";

const GET_POST: &str = r#"["GET", "POST"]"#;

pub const PRESETS: &[Preset] = &[
    Preset {
        name: "openai",
        host: "api.openai.com",
        extra_hosts: &[],
        dummy_prefix: "sk-credshim-openai-",
        allow_methods: GET_POST,
        inject: r#"{ header = "authorization" }"#,
        allow_paths: r#"["/v1/chat/completions", "/v1/responses", "/v1/completions", "/v1/embeddings", "/v1/models", "/v1/moderations", "/v1/audio", "/v1/images"]"#,
        env: "OPENAI_API_KEY",
        base_url_prefix: "/openai",
    },
    Preset {
        name: "anthropic",
        host: "api.anthropic.com",
        extra_hosts: &[],
        dummy_prefix: "sk-ant-credshim-",
        allow_methods: GET_POST,
        inject: r#"{ header = "x-api-key" }"#,
        allow_paths: r#"["/v1/messages", "/v1/models", "/v1/complete"]"#,
        env: "ANTHROPIC_API_KEY",
        base_url_prefix: "/anthropic",
    },
    Preset {
        name: "gemini",
        host: "generativelanguage.googleapis.com",
        extra_hosts: &[],
        dummy_prefix: "credshim-gemini-",
        allow_methods: GET_POST,
        inject: r#"{ header = "x-goog-api-key", query = "key" }"#,
        allow_paths: r#"["/v1beta/models", "/v1/models", "/v1beta/files", "/upload/v1beta/files"]"#,
        env: "GEMINI_API_KEY",
        base_url_prefix: "/gemini",
    },
    Preset {
        name: "github",
        host: "api.github.com",
        extra_hosts: &["uploads.github.com"],
        dummy_prefix: GITHUB_DUMMY_PREFIX,
        allow_methods: r#"["GET", "POST", "PATCH", "PUT", "DELETE"]"#,
        inject: r#"{ header = "authorization" }"#,
        allow_paths: r#"["/graphql", "/repos", "/user", "/users", "/orgs", "/search", "/notifications", "/gists", "/rate_limit", "/licenses", "/gitignore", "/user-attachments"]"#,
        env: "GH_TOKEN",
        base_url_prefix: "/github",
    },
];

pub struct SshPreset {
    pub name: &'static str,
    rule: &'static str,
    users: &'static [&'static str],
    host_keys: &'static [&'static str],
}

pub const SSH_PRESETS: &[SshPreset] = &[SshPreset {
    name: "github-ssh",
    rule: "github",
    users: &["git"],
    host_keys: &[
        "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
        "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",
        "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
    ],
}];

pub const AWS_PRESET: &str = "aws";
pub const AWS_SSO_PRESET: &str = "aws-sso";

pub fn preset_for_host(host: &str) -> Option<&'static str> {
    PRESETS
        .iter()
        .find(|preset| {
            std::iter::once(&preset.host)
                .chain(preset.extra_hosts)
                .any(|known| known.eq_ignore_ascii_case(host))
        })
        .map(|preset| preset.name)
}

pub fn preset_for_host_keys(keys: &[String]) -> Option<&'static str> {
    SSH_PRESETS
        .iter()
        .find(|preset| {
            !keys.is_empty()
                && keys
                    .iter()
                    .all(|key| preset.host_keys.contains(&key.as_str()))
        })
        .map(|preset| preset.name)
}

pub fn names() -> impl Iterator<Item = &'static str> {
    PRESETS
        .iter()
        .map(|preset| preset.name)
        .chain(SSH_PRESETS.iter().map(|preset| preset.name))
        .chain([AWS_PRESET, AWS_SSO_PRESET])
}

pub fn render(name: &str) -> Option<String> {
    if name == AWS_PRESET {
        return Some(render_aws());
    }
    if name == AWS_SSO_PRESET {
        return Some(render_aws_sso());
    }
    PRESETS
        .iter()
        .find(|preset| preset.name == name)
        .map(Preset::render)
        .or_else(|| {
            SSH_PRESETS
                .iter()
                .find(|preset| preset.name == name)
                .map(SshPreset::render)
        })
}

fn render_aws() -> String {
    format!(
        "[[aws_key]]\nname = \"aws\"\ndummy_access_key_id = \"{dummy}\"\naccess_key_id = \"aws-access-key-id\"\nsecret_access_key = \"aws-secret-access-key\"\n",
        dummy = dummy::generate("CREDSHIMAWS"),
    )
}

fn render_aws_sso() -> String {
    format!(
        "[[aws_sso_session]]\nname = \"sso\"\nstart_url = \"https://your-portal.awsapps.com/start\"\nregion = \"us-east-1\"\n\n[[aws_sso_role]]\nname = \"aws-sso\"\ndummy_access_key_id = \"{dummy}\"\nsession = \"sso\"\naccount_id = \"123456789012\"\nrole_name = \"Developer\"\n",
        dummy = dummy::generate("CREDSHIMAWS"),
    )
}

impl SshPreset {
    fn render(&self) -> String {
        format!(
            "[[ssh_key]]\nname = \"{rule}\"\nsecret = \"ssh-{rule}\"\nusers = [{users}]\nhost_keys = [{host_keys}]\n",
            rule = self.rule,
            users = quoted(self.users),
            host_keys = quoted(self.host_keys),
        )
    }
}

pub fn http_preset(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|preset| preset.name == name)
}

pub fn http_preset_names() -> String {
    PRESETS
        .iter()
        .map(|preset| preset.name)
        .collect::<Vec<_>>()
        .join(", ")
}

impl Preset {
    pub fn env(&self) -> &'static str {
        self.env
    }

    pub fn base_url_prefix(&self) -> &'static str {
        self.base_url_prefix
    }

    fn render(&self) -> String {
        self.render_as(self.name, Some(self.env), self.base_url_prefix)
            .0
    }

    pub fn render_as(
        &self,
        name: &str,
        env: Option<&str>,
        base_url_prefix: &str,
    ) -> (String, String) {
        let dummy = dummy::generate(self.dummy_prefix);
        let extra_hosts = if self.extra_hosts.is_empty() {
            String::new()
        } else {
            format!("extra_hosts = [{}]\n", quoted(self.extra_hosts))
        };
        let env = env.map_or_else(String::new, |env| format!("env = \"{env}\"\n"));
        let text = format!(
            "[[rule]]\nname = \"{name}\"\nhost = \"{host}\"\n{extra_hosts}secret = \"{name}\"\ndummy = \"{dummy}\"\n{env}inject = {inject}\nallow_methods = {allow_methods}\nallow_paths = {allow_paths}\nbase_url_prefix = \"{base_url_prefix}\"\n",
            host = self.host,
            inject = self.inject,
            allow_methods = self.allow_methods,
            allow_paths = self.allow_paths,
        );
        (text, dummy)
    }
}

fn quoted(values: &[&str]) -> String {
    values
        .iter()
        .map(|value| format!("\"{value}\""))
        .collect::<Vec<_>>()
        .join(", ")
}
