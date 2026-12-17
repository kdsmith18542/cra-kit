# bash completion for cra-kit
# Static completion lists; no dynamic command substitution.

_cra_kit_fill() {
    local list="$1" word
    COMPREPLY=()
    for word in $list; do
        if [[ "$word" == "$cur"* ]]; then
            COMPREPLY+=("$word")
        fi
    done
}

_cra_kit() {
    local cur prev cmd sub i
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if [ "$COMP_CWORD" -gt 0 ]; then
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    fi

    local cmds="init keygen sbom sign verify dsse vex check cbom docs diff version help"
    local global_opts="-h --help --version"

    # Locate the subcommand (first non-option word after argv[0]).
    cmd=""
    for ((i = 1; i < COMP_CWORD; i++)); do
        case "${COMP_WORDS[i]}" in
            -*) continue ;;
            *) cmd="${COMP_WORDS[i]}"; break ;;
        esac
    done

    if [ -z "$cmd" ]; then
        if [[ "$cur" == -* ]]; then
            _cra_kit_fill "$global_opts"
        else
            _cra_kit_fill "$cmds"
        fi
        return 0
    fi

    local opts=""
    local subcmds=""
    case "$cmd" in
        init)
            opts="--force -h --help" ;;
        keygen)
            opts="--out --pub --pq-out --pq-pub --lms-out --lms-pub --xmss-out --xmss-pub --passphrase-file --force -h --help" ;;
        sbom)
            opts="--map --binary --ccdb --build-log --pkg-db --rpm-manifest --yocto-spdx --elf-deps --key --pq-key --lms-key --xmss-key --cdx --spdx -h --help" ;;
        sign)
            opts="--key --pq-key --lms-key --xmss-key --type -h --help" ;;
        verify)
            opts="--pub --pq-pub --lms-pub --xmss-pub --signature --min-signatures --min-revocation-version -h --help" ;;
        dsse)
            subcmds="pae attach"
            opts="--type --out --keyid --sig --pub -h --help" ;;
        vex)
            subcmds="add list export"
            opts="--store --cve --verdict --justification --component --product --out -h --help" ;;
        check)
            opts="--sbom --binary --vex --vuln --kev --signature --pub --pq-pub --lms-pub --xmss-pub --min-signatures --min-revocation-version --policy --sarif --strict -h --help" ;;
        cbom)
            opts="--project-root --out -h --help" ;;
        docs)
            opts="--out --force -h --help" ;;
        diff)
            opts="--fail-on-findings -h --help" ;;
        version|help)
            opts="-h --help" ;;
        *)
            opts="$global_opts" ;;
    esac

    # Subcommand completion for "vex".
    if [ "$cmd" = "dsse" ]; then
        sub=""
        for ((i = 2; i < COMP_CWORD; i++)); do
            case "${COMP_WORDS[i]}" in
                -*) continue ;;
                *) sub="${COMP_WORDS[i]}"; break ;;
            esac
        done
        if [ -z "$sub" ] && [[ "$cur" != -* ]]; then
            _cra_kit_fill "$subcmds"
            return 0
        fi
        if [ "$sub" = "pae" ]; then
            opts="--type --out -h --help"
        elif [ "$sub" = "attach" ]; then
            opts="--type --out --keyid --sig --pub -h --help"
        fi
    fi

    if [ "$cmd" = "vex" ]; then
        sub=""
        for ((i = 2; i < COMP_CWORD; i++)); do
            case "${COMP_WORDS[i]}" in
                -*) continue ;;
                *) sub="${COMP_WORDS[i]}"; break ;;
            esac
        done
        if [ -z "$sub" ] && [[ "$cur" != -* ]]; then
            _cra_kit_fill "$subcmds"
            return 0
        fi
        if [ "$sub" = "add" ]; then
            opts="--cve --verdict --justification --component --product --store -h --help"
        elif [ "$sub" = "list" ]; then
            opts="--store -h --help"
        elif [ "$sub" = "export" ]; then
            opts="--out --store -h --help"
        fi
    fi

    if [[ "$cur" == -* ]]; then
        _cra_kit_fill "$opts"
        return 0
    fi

    case "$prev" in
        --verdict)
            _cra_kit_fill "affected not_affected fixed under_investigation"
            return 0 ;;
        --out|--pub|--pq-out|--pq-pub|--lms-out|--lms-pub|--xmss-out|--xmss-pub|--passphrase-file|--key|--pq-key|--lms-key|--xmss-key|--cdx|--spdx|--map|--binary|--ccdb|--build-log|--pkg-db|--rpm-manifest|--yocto-spdx|--vex|--vuln|--kev|--signature|--policy|--sarif|--project-root|--store|--type|--sig)
            if declare -F _filedir >/dev/null 2>&1; then
                _filedir
            fi
            return 0 ;;
    esac
    return 0
}

complete -F _cra_kit cra-kit
