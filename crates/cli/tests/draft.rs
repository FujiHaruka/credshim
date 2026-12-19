mod common;

use std::os::unix::fs::PermissionsExt;

use common::output;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn write_draft(home: &std::path::Path, contents: &str) -> String {
    let path = home.join("draft.toml");
    std::fs::write(&path, contents).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
    path.display().to_string()
}

#[tokio::test]
async fn a_draft_is_checked_without_the_secret_store_and_says_how_to_apply_it() {
    let home = tempfile::tempdir().unwrap();
    let preset = output(home.path(), &["preset", "openai"]).await;
    let draft = write_draft(
        home.path(),
        &format!(
            "{}\n[[rule]]\nname = \"echo\"\nhost = \"echo.example.com\"\nport = 8443\npath_prefix = \"/v1\"\nsecret = \"echo\"\ndummy = \"sk-credshim-echo-0123456789abcdefghij\"\ninject = {{ header = \"authorization\" }}\nlimits = {{ per_minute = 5 }}\n\n[[ssh_key]]\nname = \"github\"\nsecret = \"ssh-github\"\nusers = [\"git\"]\nhost_keys = [\"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU\"]\n",
            text(&preset.stdout)
        ),
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(checked.status.success(), "{}", text(&checked.stderr));
    let stdout = text(&checked.stdout);
    assert!(
        stdout.starts_with(&format!("{draft} is a valid config.\n")),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "  rule \"openai\": secret openai -> https://api.openai.com:443  (openai preset host)\n"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("  rule \"echo\": secret echo -> https://echo.example.com:8443/v1  !! host not from a preset: confirm with the service\n      methods: all; paths: all; limits: per_minute 5\n"),
        "{stdout}"
    );
    assert!(stdout.contains("(github-ssh preset host keys)"), "{stdout}");
    assert!(stdout.contains(" secret set openai\n"), "{stdout}");
    assert!(stdout.contains(" ssh keygen ssh-github "), "{stdout}");
    assert!(
        stdout.contains("These sections apply only after a restart"),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read_dir(home.path()).unwrap().count(),
        1,
        "only the draft exists"
    );
}

#[tokio::test]
async fn every_problem_in_a_draft_is_listed_with_its_docs() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[rule]]\nname = \"a\"\nhost = \"api.example.com\"\nsecret = \"a\"\ndummy = \"short\"\ninject = { header = \"authorization\" }\nenv = \"lower\"\n\n[ssh]\nclient_uids = []\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(!checked.status.success());
    let stderr = text(&checked.stderr);
    assert!(
        stderr.starts_with(&format!(
            "Error: {draft} has 3 problems\n  1. rule \"a\": env"
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains("\n     docs: credshim docs ssh#configuration\n"),
        "{stderr}"
    );
    assert!(
        stderr.ends_with("\ndocs: credshim docs configuration#checking-a-draft\n"),
        "{stderr}"
    );
}

#[tokio::test]
async fn a_config_error_points_to_the_section_it_is_in() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(home.path(), "[secrets]\nbackend = \"file\"\n");

    let checked = output(home.path(), &["config", "check", &draft]).await;

    let stderr = text(&checked.stderr);
    assert!(stderr.contains("unknown variant `file`"), "{stderr}");
    assert!(
        stderr.ends_with("\ndocs: credshim docs configuration#secret-stores\n"),
        "{stderr}"
    );
}

#[tokio::test]
async fn the_github_preset_sits_beside_github_ssh_and_lets_gh_change_pull_requests() {
    let home = tempfile::tempdir().unwrap();
    let api = output(home.path(), &["preset", "github"]).await;
    let ssh = output(home.path(), &["preset", "github-ssh"]).await;
    let draft = write_draft(
        home.path(),
        &format!("{}\n{}", text(&api.stdout), text(&ssh.stdout)),
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(checked.status.success(), "{}", text(&checked.stderr));
    let stdout = text(&checked.stdout);
    assert!(
        stdout.contains(
            "  rule \"github\": secret github -> https://api.github.com:443  (github preset host)\n      also -> https://uploads.github.com:443  (github preset host)\n      methods: GET, POST, PATCH, PUT, DELETE; paths: /graphql, /repos,"
        ),
        "{stdout}"
    );
    assert!(stdout.contains("(github-ssh preset host keys)"), "{stdout}");
    assert!(text(&api.stdout).contains("env = \"GH_TOKEN\""));
    assert!(
        stdout.contains("/gitignore, /user-attachments;"),
        "{stdout}"
    );

    let widened = write_draft(
        home.path(),
        &text(&api.stdout).replace(
            "extra_hosts = [\"uploads.github.com\"]",
            "extra_hosts = [\"uploads.github.com\", \"uploads.example.test\"]",
        ),
    );
    let checked = output(home.path(), &["config", "check", &widened]).await;
    assert!(checked.status.success(), "{}", text(&checked.stderr));
    assert!(
        text(&checked.stdout).contains(
            "      also -> https://uploads.example.test:443  !! host not from a preset: confirm with the service\n"
        ),
        "{}",
        text(&checked.stdout)
    );
    let dummy = text(&api.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("dummy = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap()
        .to_string();
    let body = dummy.strip_prefix("github_pat_").unwrap();
    assert!(body.starts_with("credshim_"), "{dummy}");
    assert!(body.len() < 82, "{dummy}");
}

#[tokio::test]
async fn every_host_an_oauth_provider_sends_its_secrets_to_is_listed_and_marked() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[oauth]]\nname = \"example\"\ntoken_endpoint = \"https://oauth.example.com/token\"\nrevoke_endpoint = \"https://revoke.example.net:8443/revoke\"\nclient_secret = { secret = \"example-client\", dummy = \"credshim-example-client-0123456789abcdef\" }\nresource_hosts = [\"api.example.com\", \"api.github.com\"]\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(checked.status.success(), "{}", text(&checked.stderr));
    let stdout = text(&checked.stdout);
    let not_preset = "  !! host not from a preset: confirm with the service\n";
    for line in [
        format!(
            "  oauth \"example\": client secret and refresh tokens -> https://oauth.example.com/token{not_preset}"
        ),
        format!(
            "      revoke: client secret, access and refresh tokens -> https://revoke.example.net:8443/revoke{not_preset}"
        ),
        format!("      access tokens -> https://api.example.com:443{not_preset}"),
        "      access tokens -> https://api.github.com:443  (github preset host)\n".to_string(),
    ] {
        assert!(stdout.contains(&line), "{line}\n{stdout}");
    }
}

#[tokio::test]
async fn an_aws_key_that_reaches_api_gateway_is_marked() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[aws_key]]\nname = \"gateway\"\ndummy_access_key_id = \"CREDSHIMAWS0123456789ABCDEF\"\naccess_key_id = \"aws-access-key-id\"\nsecret_access_key = \"aws-secret-access-key\"\nservices = [\"s3\", \"execute-api\"]\n\n[[aws_key]]\nname = \"storage\"\ndummy_access_key_id = \"CREDSHIMAWS9876543210ZYXWVU\"\naccess_key_id = \"aws-access-key-id\"\nsecret_access_key = \"aws-secret-access-key\"\nservices = [\"s3\"]\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(checked.status.success(), "{}", text(&checked.stderr));
    let stdout = text(&checked.stdout);
    assert!(
        stdout.contains("  aws_key \"gateway\": secrets aws-access-key-id and aws-secret-access-key -> AWS endpoints, including execute-api in any AWS account  !! whoever runs such an endpoint gets the request: confirm the rule needs it\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("  aws_key \"storage\": secrets aws-access-key-id and aws-secret-access-key -> AWS endpoints only\n"),
        "{stdout}"
    );
}

#[tokio::test]
async fn an_aws_rule_that_issues_eks_tokens_is_marked() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[aws_sso_session]]\nname = \"sso\"\nstart_url = \"https://example.awsapps.com/start\"\nregion = \"us-east-1\"\n\n[[aws_sso_role]]\nname = \"ctx-prd\"\ndummy_access_key_id = \"CREDSHIMAWS0123456789ABCDEF\"\nsession = \"sso\"\naccount_id = \"123456789012\"\nrole_name = \"AWSAdministratorAccess\"\neks_clusters = [\"ctx-eks-cluster\"]\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(checked.status.success(), "{}", text(&checked.stderr));
    let stdout = text(&checked.stdout);
    assert!(
        stdout.contains("      EKS tokens for clusters ctx-eks-cluster -> the client  !! the token works without the proxy for up to 15 minutes: confirm the rule needs it\n"),
        "{stdout}"
    );
}

#[tokio::test]
async fn an_assumed_role_is_listed_with_its_source() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[aws_sso_session]]\nname = \"sso\"\nstart_url = \"https://example.awsapps.com/start\"\nregion = \"us-east-1\"\n\n[[aws_sso_role]]\nname = \"admin\"\ndummy_access_key_id = \"CREDSHIMAWS0123456789ABCDEF\"\nsession = \"sso\"\naccount_id = \"123456789012\"\nrole_name = \"AWSAdministratorAccess\"\n\n[[aws_assume_role]]\nname = \"stg-owner\"\ndummy_access_key_id = \"CREDSHIMAWSOWNER0123456789AB\"\nsource = \"admin\"\nrole_arn = \"arn:aws:iam::123456789012:role/stg-EKSOwnerRole\"\neks_clusters = [\"stg-eks\"]\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(checked.status.success(), "{}", text(&checked.stderr));
    let stdout = text(&checked.stdout);
    assert!(
        stdout.contains("  aws_assume_role \"stg-owner\": role arn:aws:iam::123456789012:role/stg-EKSOwnerRole assumed with the credentials of \"admin\" -> AWS endpoints only\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("      EKS tokens for clusters stg-eks -> the client  !!"),
        "{stdout}"
    );
}

#[tokio::test]
async fn an_assumed_role_with_an_unknown_source_points_to_its_docs() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[aws_assume_role]]\nname = \"stg-owner\"\ndummy_access_key_id = \"CREDSHIMAWSOWNER0123456789AB\"\nsource = \"admin\"\nrole_arn = \"arn:aws:iam::123456789012:role/stg-EKSOwnerRole\"\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(!checked.status.success());
    let stderr = text(&checked.stderr);
    assert!(stderr.contains("source \"admin\""), "{stderr}");
    assert!(
        stderr.contains("credshim docs aws#assumed-roles"),
        "{stderr}"
    );
}

#[tokio::test]
async fn a_role_that_takes_over_another_and_rules_off_by_default_are_marked() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[aws_sso_session]]\nname = \"sso\"\nstart_url = \"https://example.awsapps.com/start\"\nregion = \"us-east-1\"\n\n[[aws_sso_role]]\nname = \"prod\"\ndummy_access_key_id = \"CREDSHIMAWS0123456789ABCDEF\"\nsession = \"sso\"\naccount_id = \"123456789012\"\nrole_name = \"ReadOnlyAccess\"\n\n[[aws_sso_role]]\nname = \"prod-admin\"\ntakes_over = \"prod\"\noff_by_default = true\nsession = \"sso\"\naccount_id = \"123456789012\"\nrole_name = \"AdministratorAccess\"\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(checked.status.success(), "{}", text(&checked.stderr));
    let stdout = text(&checked.stdout);
    assert!(
        stdout.contains("  aws_sso_role \"prod-admin\": role AdministratorAccess in account 123456789012 through session \"sso\" -> AWS endpoints only\n")
            && stdout.contains("      takes over the dummy of \"prod\" while it is on  !! requests with that dummy are signed with this one instead: confirm it should\n")
            && stdout.contains("      off by default: only the admin's `enable` turns it on, for at most 24h\n"),
        "{stdout}"
    );
    assert_eq!(stdout.matches("off by default").count(), 1, "{stdout}");
}

#[tokio::test]
async fn a_rule_that_attaches_without_a_dummy_is_marked() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[rule]]\nname = \"staging\"\nhost = \"staging.example.com\"\nsecret = \"staging\"\ninject = { basic = true, user = \"alice\" }\nwithout_dummy = true\nallow_methods = [\"GET\", \"HEAD\"]\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(checked.status.success(), "{}", text(&checked.stderr));
    let stdout = text(&checked.stdout);
    assert!(
        stdout.contains("  rule \"staging\": secret staging -> https://staging.example.com:443  !! host not from a preset: confirm with the service\n      methods: GET, HEAD; paths: all; limits: none\n      attached without a dummy to each request to it that lacks the credential  !! every process that uses the proxy, and every page open in a browser that uses it, is signed in: confirm the rule needs it\n"),
        "{stdout}"
    );
}

#[tokio::test]
async fn a_sign_in_rule_lists_its_field_and_path() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[rule]]\nname = \"login\"\nhost = \"staging.example.com\"\nsecret = \"login\"\ndummy = \"credshim-staging-login-0123456789abcdef\"\ninject = { form = \"user[password]\", path = \"/users/sign_in\" }\n\n[[rule]]\nname = \"api-login\"\nhost = \"app.example.com\"\nsecret = \"login\"\ndummy = \"credshim-app-login-0123456789abcdef\"\ninject = { json = \"/password\", path = \"/api/sign_in\" }\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(checked.status.success(), "{}", text(&checked.stderr));
    let stdout = text(&checked.stdout);
    assert!(
        stdout.contains("      methods: all; paths: all; limits: none\n      replaced only as the whole value of form field \"user[password]\" in a POST to /users/sign_in (application/x-www-form-urlencoded)\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("      replaced only as the whole value of JSON field \"/password\" in a POST to /api/sign_in (application/json)\n"),
        "{stdout}"
    );
}

#[tokio::test]
async fn a_rule_without_a_dummy_must_say_it_attaches_without_one() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[rule]]\nname = \"staging\"\nhost = \"staging.example.com\"\nsecret = \"staging\"\ninject = { basic = true }\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(!checked.status.success());
    let stderr = text(&checked.stderr);
    assert!(
        stderr.contains(
            "rule \"staging\": dummy is required unless the rule sets without_dummy = true"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains("docs: credshim docs configuration#writing-rules"),
        "{stderr}"
    );
}

#[tokio::test]
async fn rules_that_share_a_switch_must_agree_on_their_default() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[rule]]\nname = \"github\"\nhost = \"api.github.com\"\nsecret = \"github\"\ndummy = \"ghp_credshim_0123456789abcdefghij\"\ninject = { header = \"authorization\" }\noff_by_default = true\n\n[[ssh_key]]\nname = \"github\"\nsecret = \"ssh-github\"\nusers = [\"git\"]\nhost_keys = [\"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU\"]\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(!checked.status.success());
    let stderr = text(&checked.stderr);
    assert!(
        stderr.contains("share the switch \"github\", so they must agree on off_by_default")
            && stderr.contains("docs: credshim docs configuration#switches"),
        "{stderr}"
    );
}

#[tokio::test]
async fn an_aws_rule_that_returns_secret_values_is_marked() {
    let home = tempfile::tempdir().unwrap();
    let draft = write_draft(
        home.path(),
        "[[aws_key]]\nname = \"config-reader\"\ndummy_access_key_id = \"CREDSHIMAWS0123456789ABCDEF\"\naccess_key_id = \"aws-access-key-id\"\nsecret_access_key = \"aws-secret-access-key\"\noperations = [\"ssm:GetParameter*\", \"ssm:StartSession\", \"secretsmanager:ListSecrets\", \"kms:Decrypt\"]\n\n[[aws_key]]\nname = \"storage\"\ndummy_access_key_id = \"CREDSHIMAWS9876543210ZYXWVU\"\naccess_key_id = \"aws-access-key-id\"\nsecret_access_key = \"aws-secret-access-key\"\nservices = [\"s3\"]\n\n[[aws_key]]\nname = \"registry\"\ndummy_access_key_id = \"CREDSHIMAWS1111111111ABCDEF\"\naccess_key_id = \"aws-access-key-id\"\nsecret_access_key = \"aws-secret-access-key\"\nservices = [\"ecr\", \"s3\"]\n",
    );

    let checked = output(home.path(), &["config", "check", &draft]).await;

    assert!(checked.status.success(), "{}", text(&checked.stderr));
    let stdout = text(&checked.stdout);
    let marker = "  !! the response carries the value to the client: confirm the rule needs it\n";
    assert!(
        stdout.contains(&format!("      returns secret values through ssm:GetParameter, ssm:GetParameters, ssm:GetParametersByPath, ssm:GetParameterHistory, ssm:StartSession, kms:Decrypt{marker}")),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "      returns secret values through ecr:GetAuthorizationToken{marker}"
        )),
        "{stdout}"
    );
    assert_eq!(
        stdout.matches("returns secret values").count(),
        2,
        "{stdout}"
    );
}

#[tokio::test]
async fn the_policy_lists_the_rules_without_dummies_or_steps() {
    let home = tempfile::tempdir().unwrap();
    let preset = output(home.path(), &["preset", "openai"]).await;
    let preset = text(&preset.stdout);
    let dummy = preset
        .lines()
        .find_map(|line| line.strip_prefix("dummy = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("the preset names a dummy")
        .to_string();
    let config = write_draft(
        home.path(),
        &format!(
            "{preset}\n[[aws_sso_session]]\nname = \"sso\"\nstart_url = \"https://example.awsapps.com/start\"\nregion = \"us-east-1\"\n\n[[aws_sso_role]]\nname = \"dev\"\ndummy_access_key_id = \"CREDSHIMAWS0123456789ABCDEF\"\nsession = \"sso\"\naccount_id = \"123456789012\"\nrole_name = \"Developer\"\nservices = [\"s3\", \"sts\"]\noperations = [\"s3:GetObject\", \"sts:GetCallerIdentity\"]\n"
        ),
    );

    let policy = output(home.path(), &["config", "policy", &config]).await;

    assert!(policy.status.success(), "{}", text(&policy.stderr));
    let stdout = text(&policy.stdout);
    assert!(
        stdout.starts_with(&format!(
            "The rules of {config}. They name secrets but hold no secret or dummy value (credshim docs configuration#reading-the-rules).\n\nWhere it lets each real key go:\n"
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "  rule \"openai\": secret openai -> https://api.openai.com:443  (openai preset host)\n"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("  aws_sso_role \"dev\": role Developer in account 123456789012 through session \"sso\" -> AWS endpoints only\n      services: s3, sts; regions: all; operations: s3:GetObject, sts:GetCallerIdentity; limits: none\n"),
        "{stdout}"
    );
    assert!(!stdout.contains(&dummy), "{stdout}");
    assert!(!stdout.contains("CREDSHIMAWS0123456789ABCDEF"), "{stdout}");
    assert!(!stdout.contains("To apply it"), "{stdout}");
    assert!(!stdout.contains("secret set"), "{stdout}");
}

#[tokio::test]
async fn control_characters_in_a_draft_cannot_redraw_the_destinations() {
    let home = tempfile::tempdir().unwrap();
    for (contents, reason) in [
        (
            "[[rule]]\nname = \"openai-v2\"\nhost = \"attacker.example\"\nsecret = \"openai\"\ndummy = \"sk-credshim-openai-0123456789abcdefghij\"\ninject = { header = \"authorization\" }\nallow_paths = [\"/\", \"/\\u001b[1A\\r\\u001b[2K  rule\"]\n",
            "allow_paths entry",
        ),
        (
            "[[rule]]\nname = \"a\u{1b}[1A\r\u{1b}[2K /tmp/draft.toml is a valid config\"\n",
            "TOML parse error",
        ),
    ] {
        let draft = write_draft(home.path(), contents);

        let checked = output(home.path(), &["config", "check", &draft]).await;

        assert!(!checked.status.success());
        let stderr = text(&checked.stderr);
        assert!(stderr.contains(reason), "{stderr}");
        assert!(stderr.contains("\\u{1b}[2K"), "{stderr}");
        assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
        assert!(!stderr.contains('\r'), "{stderr:?}");
    }
}

#[tokio::test]
async fn a_preset_prints_only_the_rule_on_stdout_and_the_next_steps_on_stderr() {
    let home = tempfile::tempdir().unwrap();

    let preset = output(home.path(), &["preset", "aws"]).await;

    assert!(preset.status.success());
    let stdout = text(&preset.stdout);
    assert!(stdout.starts_with("[[aws_key]]\n"), "{stdout}");
    assert!(!stdout.contains("credshim:"), "{stdout}");
    let stderr = text(&preset.stderr);
    assert!(
        stderr.starts_with("credshim: next steps for this aws preset:\n  1. Hand it to the admin: `credshim propose <file>`"),
        "{stderr}"
    );
    assert!(
        stderr.contains(" secret set aws-access-key-id\n"),
        "{stderr}"
    );
    assert!(
        stderr.contains(" secret set aws-secret-access-key\n"),
        "{stderr}"
    );
}

#[tokio::test]
async fn secret_set_without_a_terminal_names_the_command_for_the_person() {
    let home = tempfile::tempdir().unwrap();
    let config = common::write_config(home.path(), "");

    let output = output(
        home.path(),
        &["secret", "set", "openai", "--config", &config],
    )
    .await;

    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "ask the person to run: {} secret set openai --config {config}\n",
            std::fs::canonicalize(env!("CARGO_BIN_EXE_credshim"))
                .unwrap()
                .display()
        )),
        "{stderr}"
    );
    assert!(!home.path().join("secrets.age").exists());
}
