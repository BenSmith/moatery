# bash completion for moathut, installed as
# /usr/share/bash-completion/completions/moathut

# Where moathut keeps huts and credentials: XDG_CONFIG_HOME when it is
# absolute, as paths.user_dirs reads it, else ~/.config.
_moathut_config() {
    if [[ $XDG_CONFIG_HOME == /* ]]; then
        printf '%s\n' "$XDG_CONFIG_HOME/moatery"
    else
        printf '%s\n' "$HOME/.config/moatery"
    fi
}

_moathut_huts() {
    local f root
    root=$(_moathut_config)
    for f in "$root"/hut/*/hut.json; do
        [[ -f $f ]] || continue
        f=${f%/hut.json}
        printf '%s\n' "${f##*/}"
    done
}

_moathut_credentials() {
    local f root
    root=$(_moathut_config)
    for f in "$root"/credentials/*.json; do
        [[ -f $f ]] || continue
        f=${f%.json}
        printf '%s\n' "${f##*/}"
    done
}

_moathut_takes_value() {
    case $1 in
        --network-policy | --image | --mount | --seccomp | --like | \
            --request-filters | --method | --path | --host | --drop-host | \
            --env | --auth-header | --auth-format | --placeholder-prefix | \
            --preserve-fds | --status | --credential | --override | \
            --since | --via)
            return 0 ;;
    esac
    return 1
}

_moathut() {
    local cur prev words cword split
    _init_completion -s || return

    # The words so far that are not options or their values. After `--`
    # come the hut's command and its words, which are not moathut's.
    local i pos=()
    for ((i = 1; i < cword; i++)); do
        case ${words[i]} in
            --) return ;;
            -*)
                if _moathut_takes_value "${words[i]}"; then
                    ((i++))
                    [[ ${words[i]} == = ]] && ((i++))
                fi ;;
            *) pos+=("${words[i]}") ;;
        esac
    done

    case $prev in
        --network-policy)
            _filedir
            COMPREPLY+=($(compgen -W "none" -- "$cur"))
            return ;;
        --mount) _filedir -d; return ;;
        --request-filters) _filedir; return ;;
        --seccomp)
            _filedir
            COMPREPLY+=($(compgen -W "strict debug" -- "$cur"))
            return ;;
        --like)
            COMPREPLY=($(compgen -W "$(_moathut_huts)" -- "$cur"))
            return ;;
        --credential)
            COMPREPLY=($(compgen -W "$(_moathut_credentials)" -- "$cur"))
            return ;;
        --method | --override)
            COMPREPLY=($(compgen -W "GET HEAD POST PUT PATCH DELETE
                OPTIONS" -- "$cur"))
            return ;;
        --image | --path | --host | --drop-host | --env | --auth-header | \
            --auth-format | --placeholder-prefix | --status | --since)
            return ;;
    esac

    local command=${pos[0]} n=$((${#pos[@]} - 1)) options="" names=""
    case $command in
        "")
            options="--version"
            names="create enter cp log explain rule review network-policy
                request-filters stop rm ls doctor credential ssh ssh-config
                ptyxis" ;;
        create)
            options="--network-policy --image --mount --autostart --seccomp
                --request-filters --no-ssh --like --dry-run" ;;
        enter)
            options="--root --preserve-fds"
            ((n == 0)) && names=$(_moathut_huts) ;;
        cp)
            # Host paths, and each hut as NAME:, whose paths are not
            # completed: bash splits the word at the colon.
            if [[ $cur != -* && $prev != : ]]; then
                _filedir
                local name only=1
                for name in $(_moathut_huts); do
                    [[ $name: == "$cur"* ]] && COMPREPLY+=("$name:")
                done
                for name in "${COMPREPLY[@]}"; do
                    [[ $name == *: ]] || only=
                done
                [[ $only && ${#COMPREPLY[@]} -gt 0 ]] && compopt -o nospace
                return
            fi ;;
        log)
            options="--refused --json"
            ((n == 0)) && names=$(_moathut_huts) ;;
        explain)
            options="--method --path --override --json"
            ((n == 0)) && names=$(_moathut_huts) ;;
        rule)
            case ${pos[1]} in
                "") names="allow block splice rm ls" ;;
                allow) options="--method --path --credential --internal" ;;
                block) options="--method --path --status" ;;
                splice) options="--internal --replace" ;;
                rm) options="--method --path --internal" ;;
                ls) options="--json" ;;
            esac
            [[ ${pos[1]} && $n == 1 ]] && names=$(_moathut_huts) ;;
        review)
            options="--since"
            ((n == 0)) && names=$(_moathut_huts) ;;
        network-policy | request-filters | stop)
            ((n == 0)) && names=$(_moathut_huts) ;;
        rm)
            options="--home"
            ((n == 0)) && names=$(_moathut_huts) ;;
        ssh)
            ((n == 0)) && names=$(_moathut_huts) ;;
        ssh-config)
            options="--via"
            ((n == 0)) && names=$(_moathut_huts) ;;
        ptyxis)
            options="--remove"
            ((n == 0)) && names=$(_moathut_huts) ;;
        ls)
            options="--json" ;;
        doctor)
            options="--json"
            ((n == 0)) && names=$(_moathut_huts) ;;
        credential)
            case ${pos[1]} in
                "") names="add ls rm" ;;
                add)
                    options="--host --drop-host --env --auth-header
                        --auth-format --placeholder-prefix"
                    ((n == 1)) && names=$(_moathut_credentials) ;;
                ls) options="--json" ;;
                rm) ((n == 1)) && names=$(_moathut_credentials) ;;
            esac ;;
    esac

    if [[ $cur == -* ]]; then
        COMPREPLY=($(compgen -W "$options --help" -- "$cur"))
    else
        COMPREPLY=($(compgen -W "$names" -- "$cur"))
    fi
} && complete -F _moathut moathut
