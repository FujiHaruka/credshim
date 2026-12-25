use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use credshim_aws::eks::ApiVersion;
use credshim_mitm::{EksToken, ProbeError, TokenRequest};
use secrecy::ExposeSecret;

use crate::ini;

pub const TOPIC: &str = "aws#amazon-eks";
const TIMEOUT: Duration = Duration::from_secs(30);
const CA_VARIABLES: [&str; 3] = ["AWS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"];

pub struct GetToken<'a> {
    pub cluster_name: &'a str,
    pub region: Option<&'a str>,
    pub profile: Option<&'a str>,
    pub role_arn: Option<&'a str>,
}

pub async fn get_token(args: &GetToken<'_>) -> anyhow::Result<()> {
    let proxy: SocketAddr = crate::doctor::proxy_from_env().context(
        "HTTPS_PROXY does not name the proxy; load the proxy environment first (. /etc/credshim/env)",
    )?;
    let (ca_variable, ca_path) = CA_VARIABLES
        .iter()
        .find_map(|name| var(name).map(|path| (*name, PathBuf::from(path))))
        .context("none of AWS_CA_BUNDLE, NODE_EXTRA_CA_CERTS or SSL_CERT_FILE is set; load the proxy environment first (. /etc/credshim/env)")?;
    let ca_pem = std::fs::read_to_string(&ca_path)
        .with_context(|| format!("could not read {ca_variable} ({})", ca_path.display()))?;
    let files = AwsFiles::from_env();
    let profile = profile_name(args.profile);
    let dummy = dummy_access_key_id(args.profile.is_some(), &profile, &files)?;
    let region = region(args.region, &profile, &files)?;
    let request = TokenRequest {
        cluster: args.cluster_name.to_string(),
        region,
        api_version: api_version(var("KUBERNETES_EXEC_INFO").as_deref()),
        role_arn: args.role_arn.map(str::to_string),
    };
    let answer = credshim_mitm::fetch_eks_token(
        proxy,
        &ca_pem,
        &ca_path.display().to_string(),
        &dummy,
        &request,
        TIMEOUT,
    )
    .await;
    let answer = match answer {
        Err(err @ ProbeError::RoleIgnored) => bail!(
            "{err}; restart it: {}",
            crate::handoff::Handoff::current().restart()
        ),
        answer => answer?,
    };
    match answer {
        EksToken::Issued(credential) => {
            if !is_exec_credential(credential.expose_secret()) {
                bail!(
                    "the proxy did not answer with an ExecCredential, so it is likely older than this credshim; restart it: {}",
                    crate::handoff::Handoff::current().restart()
                );
            }
            std::io::stdout().write_all(credential.expose_secret().as_bytes())?;
            Ok(())
        }
        EksToken::Refused { status, message } => {
            bail!(
                "the proxy refused the EKS token ({status}):\n{}",
                message.trim_end()
            )
        }
    }
}

fn is_exec_credential(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body).is_ok_and(|credential| {
        credential.get("kind").and_then(serde_json::Value::as_str) == Some("ExecCredential")
            && credential
                .pointer("/status/token")
                .and_then(serde_json::Value::as_str)
                .is_some()
    })
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

struct AwsFiles {
    credentials: Option<String>,
    config: Option<String>,
}

impl AwsFiles {
    fn from_env() -> Self {
        let home = var("HOME").map(PathBuf::from);
        let path = |variable: &str, default: &str| {
            var(variable)
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|home| home.join(".aws").join(default)))
        };
        let read = |path: Option<PathBuf>| path.and_then(|path| std::fs::read_to_string(path).ok());
        Self {
            credentials: read(path("AWS_SHARED_CREDENTIALS_FILE", "credentials")),
            config: read(path("AWS_CONFIG_FILE", "config")),
        }
    }

    fn value(&self, profile: &str, key: &str) -> Option<String> {
        let config_section = format!("profile {profile}");
        let from_config = |section: &str| {
            self.config
                .as_deref()
                .and_then(|text| ini_value(text, section, key))
        };
        self.credentials
            .as_deref()
            .and_then(|text| ini_value(text, profile, key))
            .or_else(|| from_config(&config_section))
            .or_else(|| {
                if profile == "default" {
                    from_config(profile)
                } else {
                    None
                }
            })
    }
}

fn profile_name(flag: Option<&str>) -> String {
    flag.map(str::to_string)
        .or_else(|| var("AWS_PROFILE"))
        .or_else(|| var("AWS_DEFAULT_PROFILE"))
        .unwrap_or_else(|| "default".to_string())
}

fn dummy_access_key_id(
    profile_flag: bool,
    profile: &str,
    files: &AwsFiles,
) -> anyhow::Result<String> {
    if !profile_flag && let Some(key) = var("AWS_ACCESS_KEY_ID") {
        return Ok(key);
    }
    files.value(profile, "aws_access_key_id").with_context(|| {
        format!(
            "no dummy access key for AWS profile {profile:?}: set AWS_ACCESS_KEY_ID from /etc/credshim/keys.env, or give the profile aws_access_key_id"
        )
    })
}

fn region(flag: Option<&str>, profile: &str, files: &AwsFiles) -> anyhow::Result<String> {
    flag.map(str::to_string)
        .or_else(|| var("AWS_REGION"))
        .or_else(|| var("AWS_DEFAULT_REGION"))
        .or_else(|| files.value(profile, "region"))
        .with_context(|| {
            format!(
                "no region: pass --region, set AWS_REGION, or give AWS profile {profile:?} a region"
            )
        })
}

fn api_version(exec_info: Option<&str>) -> ApiVersion {
    exec_info
        .and_then(|info| serde_json::from_str::<serde_json::Value>(info).ok())
        .and_then(|info| {
            info.get("apiVersion")
                .and_then(serde_json::Value::as_str)
                .and_then(ApiVersion::parse)
        })
        .unwrap_or_default()
}

fn ini_value(text: &str, section: &str, key: &str) -> Option<String> {
    let mut current: Option<String> = None;
    for line in text.lines() {
        if let Some(name) = ini::section(line) {
            current = Some(name);
        } else if current.as_deref() == Some(section)
            && let Some((name, value)) = ini::key_value(line)
            && name == key
        {
            return Some(value.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const CREDENTIALS: &str = "[default]\naws_access_key_id = CREDSHIMAWSDEFAULT\n\n[ctx-prd]\naws_access_key_id=CREDSHIMAWSPRD\n";
    const CONFIG: &str = "[default]\nregion = us-east-1\n\n[profile  ctx-prd]\n# comment\nregion = ap-northeast-1\naws_access_key_id = CREDSHIMAWSFROMCONFIG\n\n[profile only-config]\naws_access_key_id = CREDSHIMAWSONLYCONFIG\n";

    fn files() -> AwsFiles {
        AwsFiles {
            credentials: Some(CREDENTIALS.into()),
            config: Some(CONFIG.into()),
        }
    }

    #[test]
    fn profiles_read_the_credentials_file_before_the_config_file() {
        let files = files();
        assert_eq!(
            files.value("ctx-prd", "aws_access_key_id").as_deref(),
            Some("CREDSHIMAWSPRD")
        );
        assert_eq!(
            files.value("only-config", "aws_access_key_id").as_deref(),
            Some("CREDSHIMAWSONLYCONFIG")
        );
        assert_eq!(
            files.value("default", "aws_access_key_id").as_deref(),
            Some("CREDSHIMAWSDEFAULT")
        );
        assert_eq!(
            files.value("ctx-prd", "region").as_deref(),
            Some("ap-northeast-1")
        );
        assert_eq!(
            files.value("default", "region").as_deref(),
            Some("us-east-1")
        );
        assert_eq!(files.value("missing", "region"), None);
    }

    #[test]
    fn the_default_profile_is_also_read_from_profile_default_in_the_config_file() {
        let files = AwsFiles {
            credentials: None,
            config: Some("[profile default]\nregion = eu-west-1\n".into()),
        };
        assert_eq!(
            files.value("default", "region").as_deref(),
            Some("eu-west-1")
        );
    }

    #[test]
    fn text_after_a_section_header_does_not_hide_the_section() {
        let files = AwsFiles {
            credentials: None,
            config: Some(
                "[profile dev]\nregion = eu-west-1\n\n[profile prd]  ; production\naws_access_key_id = CREDSHIMAWSPRD\n"
                    .into(),
            ),
        };
        assert_eq!(files.value("dev", "aws_access_key_id"), None);
        assert_eq!(
            files.value("prd", "aws_access_key_id").as_deref(),
            Some("CREDSHIMAWSPRD")
        );
    }

    #[test]
    fn a_colon_separates_keys_from_values_as_in_the_aws_cli() {
        let files = AwsFiles {
            credentials: Some("[default]\naws_access_key_id: CREDSHIMAWSCOLON\n".into()),
            config: Some(
                "[default]\nrole_arn = arn:aws:iam::123456789012:role/x\nregion: eu-west-1\n"
                    .into(),
            ),
        };
        assert_eq!(
            files.value("default", "aws_access_key_id").as_deref(),
            Some("CREDSHIMAWSCOLON")
        );
        assert_eq!(
            files.value("default", "role_arn").as_deref(),
            Some("arn:aws:iam::123456789012:role/x")
        );
        assert_eq!(
            files.value("default", "region").as_deref(),
            Some("eu-west-1")
        );
    }

    #[test]
    fn key_names_are_read_in_any_case_as_in_the_aws_cli() {
        let files = AwsFiles {
            credentials: Some("[default]\nAWS_Access_Key_ID = CREDSHIMAWSCASE\n".into()),
            config: None,
        };
        assert_eq!(
            files.value("default", "aws_access_key_id").as_deref(),
            Some("CREDSHIMAWSCASE")
        );
    }

    #[test]
    fn only_an_exec_credential_with_a_token_counts_as_an_answer() {
        assert!(is_exec_credential(
            r#"{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1beta1","spec":{},"status":{"token":"k8s-aws-v1.x"}}"#
        ));
        assert!(!is_exec_credential(r#"{"credshim":"doctor","tls":true}"#));
        assert!(!is_exec_credential(
            r#"{"kind":"ExecCredential","status":{}}"#
        ));
        assert!(!is_exec_credential("not json"));
    }

    #[test]
    fn the_api_version_follows_kubernetes_exec_info() {
        assert_eq!(api_version(None), ApiVersion::V1Beta1);
        assert_eq!(
            api_version(Some(
                r#"{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1","spec":{"interactive":false}}"#
            )),
            ApiVersion::V1
        );
        assert_eq!(api_version(Some("not json")), ApiVersion::V1Beta1);
        assert_eq!(
            api_version(Some(r#"{"apiVersion":"client.authentication.k8s.io/v9"}"#)),
            ApiVersion::V1Beta1
        );
    }
}
