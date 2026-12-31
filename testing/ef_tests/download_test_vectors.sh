#!/usr/bin/env bash
set -Eeuo pipefail

version=${1:?missing consensus-specs release tag}
cache_root=${2:?missing archive cache directory}
output_dir=${3:?missing extraction directory}
shift 3
compliance_forks=("$@")

if [[ ! "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
	echo "Invalid release tag: ${version}" >&2
	exit 1
fi

staging=$(mktemp -d "${output_dir}.XXXXXX")
trap 'rm -rf "$staging"' EXIT
download_flags=(--progress-bar --location --show-error --retry 3 --retry-all-errors --fail)

if [[ -z "${CONSENSUS_SPECS_TEST_SOURCE:-}" ]]; then
	for cmd in jq shasum; do
		if ! command -v "$cmd" >/dev/null 2>&1; then
			echo "Error ${cmd} is not installed" >&2
			exit 1
		fi
	done
	mkdir -p "$cache_root"
fi

fetch_archive() {
	local cache_dir=$1 name=$2 url=$3 digest=$4
	shift 4
	local cached=${cache_dir}/${name} download expected
	if [[ -n "$digest" ]]; then
		if [[ ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
			echo "Unsupported digest for ${name}: ${digest}" >&2
			return 1
		fi
		expected=${digest#sha256:}
		cached=${cache_dir}/${expected}-${name}
	fi
	mkdir -p "$cache_dir"
	if [[ ! -f "$cached" ]]; then
		download=$(mktemp "${cache_dir}/.download.XXXXXX")
		if ! curl "${download_flags[@]}" --output "$download" "$@" "$url"; then
			rm -f "$download"
			return 1
		fi
		if [[ -n "$digest" ]] && ! verify_archive "$download" "$expected"; then
			rm -f "$download"
			return 1
		fi
		mv "$download" "$cached"
	elif [[ -n "$digest" ]] && ! verify_archive "$cached" "$expected"; then
		return 1
	fi
	printf '%s\n' "$cached"
}

verify_archive() {
	if ! printf '%s  %s\n' "$2" "$1" | shasum -a 256 -c --status; then
		echo "SHA-256 verification failed for $1" >&2
		return 1
	fi
}

if [[ -n "${CONSENSUS_SPECS_TEST_SOURCE:-}" ]]; then
	source_dir=$(cd "$CONSENSUS_SPECS_TEST_SOURCE" && pwd -P)
	if [[ -d "$output_dir" && "$source_dir" == "$(cd "$output_dir" && pwd -P)" ]]; then
		echo "Local vector source must be outside the extraction directory" >&2
		exit 1
	fi
	if [[ ! -r "$source_dir/.vector-version" || "$(cat "$source_dir/.vector-version")" != "$version" ]]; then
		echo "Local vector source must have a .vector-version file containing ${version}" >&2
		exit 1
	fi
	ln -s "$source_dir/tests" "$staging/tests"
	if [[ -d "$source_dir/bls12-381-tests" ]]; then
		ln -s "$source_dir/bls12-381-tests" "$staging/bls12-381-tests"
	fi
elif [[ "$version" == "nightly" || "$version" =~ ^nightly-[0-9]+$ ]]; then
	if [[ -z "${GITHUB_TOKEN:-}" ]]; then
		echo "Error GITHUB_TOKEN is not set"
		exit 1
	fi

	repo="ethereum/consensus-specs"
	api="https://api.github.com"
	auth_header="Authorization: token ${GITHUB_TOKEN}"

	if [[ "$version" == "nightly" ]]; then
		run_id=$(curl --fail -s -H "${auth_header}" \
			"${api}/repos/${repo}/actions/workflows/tests.yml/runs?branch=master&status=success&per_page=1" |
			jq -r '.workflow_runs[0].id')
	else
		run_id="${version#nightly-}"
	fi

	if [[ "${run_id}" == "null" || -z "${run_id}" ]]; then
		echo "No successful nightly workflow run found"
		exit 1
	fi

	echo "Downloading nightly test vectors for run: ${run_id}"
	curl --fail -H "${auth_header}" "${api}/repos/${repo}/actions/runs/${run_id}/artifacts" |
		jq -c '.artifacts[] | select(.name | endswith(".tar.gz"))' |
		while read -r artifact; do
			name=$(jq -r .name <<< "$artifact")
			url=$(jq -r .archive_download_url <<< "$artifact")
			digest=$(jq -r '.digest // empty' <<< "$artifact")
			cached=$(fetch_archive "${cache_root}/nightly-${run_id}" "${name}.zip" "$url" "$digest" \
				-H "$auth_header" -H 'Accept: application/vnd.github+json')
			if [[ "$name" == comptests.tar.gz ]]; then
				paths=()
				for fork in "${compliance_forks[@]}"; do
					paths+=("tests/minimal/${fork}/fork_choice_compliance")
				done
				unzip -p "$cached" "$name" | tar -xz -C "$staging" "${paths[@]}"
			else
				unzip -p "$cached" "$name" | tar -xz -C "$staging"
			fi
		done
else
	repo=ethereum/consensus-specs
	release_cache=${cache_root}/${version}
	mkdir -p "$release_cache"
	metadata=${release_cache}/release.json
	if [[ ! -e "$metadata" ]]; then
		if curl --silent --location --fail --output "$staging/release.json" \
			"https://api.github.com/repos/${repo}/releases/tags/${version}"; then
			mv "$staging/release.json" "$metadata"
		else
			rm -f "$staging/release.json"
		fi
	fi
	for archive in general minimal mainnet comptests; do
		name=${archive}.tar.gz
		digest=
		if [[ -r "$metadata" ]]; then
			digest=$(jq -r --arg name "$name" '.assets[] | select(.name == $name) | .digest // empty' "$metadata")
		fi
		cached=$(fetch_archive "$release_cache" "$name" \
			"https://github.com/${repo}/releases/download/${version}/${name}" "$digest")
		if [[ "$archive" == comptests ]]; then
			for fork in "${compliance_forks[@]}"; do
				tar -xzf "$cached" -C "$staging" "tests/minimal/${fork}/fork_choice_compliance"
			done
		else
			tar -xzf "$cached" -C "$staging"
		fi
	done
fi

if [[ -z "${CONSENSUS_SPECS_TEST_SOURCE:-}" ]]; then
	bls=$(fetch_archive "$cache_root/bls12-381-tests-v0.1.1" bls_tests_yaml.tar.gz \
		'https://github.com/ethereum/bls12-381-tests/releases/download/v0.1.1/bls_tests_yaml.tar.gz' '')
	mkdir -p "$staging/bls12-381-tests"
	tar -xzf "$bls" -C "$staging/bls12-381-tests"
fi

test -d "$staging/tests/minimal"
test -d "$staging/tests/mainnet"
printf '%s\n' "$version" > "$staging/.vector-version"
rm -rf "$output_dir"
mv "$staging" "$output_dir"
