# Tests — sentinel-toolkit

Every test case in this repository, listed so anyone can see exactly what is verified. No test uses personal data: fixtures are synthetic or generated locally.

Run them yourself:

```bash
python3 -m unittest discover -s tests
```

**36 tests total.**

## test_cli.TestFileHashCommand

- `test_match_exits_zero`
- `test_mismatch_exits_one`
- `test_missing_file_is_friendly_error`

## test_cli.TestHelpAndVersion

- `test_no_args_prints_help_and_exits_zero`
- `test_subcommand_help_has_examples`
- `test_unknown_command_is_usage_error`

## test_cli.TestOtherCommands

- `test_bad_jwt_is_friendly_error`
- `test_hash_id_json`
- `test_logs_threshold_validation`
- `test_scan_rejects_bad_ports`
- `test_scan_requires_ownership_confirmation`
- `test_url_flags`

## test_cli.TestPasswordCommand

- `test_human_output_is_aligned_and_hides_password`
- `test_json_output`

## test_ioc_logs.IocTests

- `test_defang_round_trip`
- `test_defanged_indicators_are_refanged`
- `test_extracts_and_validates`

## test_ioc_logs.LogTests

- `test_brute_force_detected`
- `test_password_spraying_flag`

## test_jwt_url_portscan.JwtTests

- `test_alg_none_and_expired_warned`
- `test_decode_round_trip`
- `test_malformed_token`

## test_jwt_url_portscan.PortscanTests

- `test_bad_port_rejected`
- `test_open_and_closed_ports_on_localhost`

## test_jwt_url_portscan.UrlTests

- `test_clean_url_low_score`
- `test_phishing_url_flagged`

## test_passwords_hashes.FileHashTests

- `test_bad_algorithm`
- `test_hash_and_verify`

## test_passwords_hashes.HashIdTests

- `test_bcrypt_prefix`
- `test_garbage_returns_empty`
- `test_md5_length`
- `test_sha256_length`

## test_passwords_hashes.PasswordTests

- `test_common_password_scores_low`
- `test_empty_password`
- `test_keyboard_walk_penalised`
- `test_long_random_password_scores_high`
