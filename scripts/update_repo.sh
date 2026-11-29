#!/usr/bin/env bash
# Cập nhật bản clone từ origin/main và kiểm tra phiên bản commit hiện tại.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

usage='Cách dùng: scripts/update_repo.sh [update|check]
  update  (mặc định) git pull --ff-only origin main rồi in commit hiện tại
  check   chỉ kiểm tra clone sạch, đúng nhánh main, khớp origin/main'

die() { printf 'Lỗi: %s\n' "$*" >&2; exit 1; }

show_commit() {
  git log -1 --no-patch --no-notes --no-show-signature --color=never \
    --format='[commit] %H | %cI | %an | %s'
}

check_clean_main() {
  [[ $(git branch --show-current) == main ]] || die 'Chạy từ nhánh main.'
  [[ -z $(git status --porcelain --untracked-files=no) ]] || \
    die 'Bản clone có thay đổi đã theo dõi. Dùng bản clone triển khai sạch.'
}

case ${1:-update} in
  update)
    check_clean_main
    git pull --quiet --ff-only origin main
    [[ $(git rev-parse HEAD) == "$(git rev-parse FETCH_HEAD)" ]] || \
      die 'HEAD khác origin/main. Kiểm tra commit cục bộ.'
    show_commit
    ;;
  check)
    check_clean_main
    git fetch --quiet origin main
    show_commit
    if [[ $(git rev-parse HEAD) == "$(git rev-parse FETCH_HEAD)" ]]; then
      echo '[OK] Khớp origin/main.'
    else
      read -r ahead behind < <(git rev-list --left-right --count HEAD...FETCH_HEAD)
      die "Lệch origin/main (cục bộ hơn $ahead, thiếu $behind commit). Chạy update_repo.sh update."
    fi
    ;;
  --help|-h) printf '%s\n' "$usage" ;;
  *) die "$usage" ;;
esac
