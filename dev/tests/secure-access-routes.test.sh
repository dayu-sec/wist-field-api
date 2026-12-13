#!/usr/bin/env bash
# 安全访问单元的 BFF 门禁：路由契约 + 契约测试。
#
#   ./dev/tests/secure-access-routes.test.sh
#
# 为什么钉：
#   1. 写面是**显式静态路径**，它会在 axum 里遮住 `/api/atlas/{*rest}` 通配；
#      静态路径只挂写方法、忘了 GET 时，读列表/详情会退化成 405（页面静默空白）。
#   2. `import-from-business-unit` 是静态段，必须排在 `{unit_id}` 之前，否则被当成 id。
#   3. 十 条路由少一条就是「页面点了没反应」，且没有编译错误能提醒。
#
# 前两项用源码静态判定（不依赖 cargo），最后再跑一次真契约测试兜底。
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
SRC="${ROOT}/src/api.rs"

pass=0
fail=0
ok() { pass=$((pass + 1)); printf '  ok   %s\n' "$*"; }
no() { fail=$((fail + 1)); printf '  FAIL %s\n' "$*" >&2; }

if [[ ! -f "${SRC}" ]]; then
  echo "找不到 ${SRC}" >&2
  exit 1
fi

# 去掉所有空白后再找固定串：rustfmt 怎么换行都不影响判定。
FLAT="$(tr -d '[:space:]' <"${SRC}")"

# flat_has <描述> <固定串>
flat_has() {
  if [[ "${FLAT}" == *"$2"* ]]; then ok "$1"; else no "$1（src/api.rs 里找不到：$2）"; fi
}

echo "① 十三条显式路由必须都在"
flat_has '单元列表/新建' '"/api/atlas/secure-access-units",get(proxy_atlas_literal).post(proxy_atlas_create_secure_access_unit)'
flat_has '从业务单元导入' '"/api/atlas/secure-access-units/import-from-business-unit",post(proxy_atlas_import_secure_access_unit)'
flat_has '全量导出' '"/api/atlas/secure-access-units/export",get(proxy_atlas_literal)'
flat_has '系统列表/新建' '"/api/atlas/secure-access-systems",get(proxy_atlas_literal).post(proxy_atlas_create_secure_access_system)'
flat_has '系统改名' '"/api/atlas/secure-access-systems/{system_id}",get(proxy_atlas_literal).patch(proxy_atlas_update_secure_access_system)'
flat_has '系统退役' '"/api/atlas/secure-access-systems/{system_id}/retire",post(proxy_atlas_retire_secure_access_system)'
flat_has '单元详情/编辑' '"/api/atlas/secure-access-units/{unit_id}",get(proxy_atlas_literal).patch(proxy_atlas_update_secure_access_unit)'
flat_has '单元退役' '"/api/atlas/secure-access-units/{unit_id}/retire",post(proxy_atlas_retire_secure_access_unit)'
flat_has '单元确认快照' '"/api/atlas/secure-access-units/{unit_id}/pin",post(proxy_atlas_pin_secure_access_unit)'
flat_has '单元生效 IP' '"/api/atlas/secure-access-units/{unit_id}/effective-ips",get(proxy_atlas_literal)'
flat_has '成员 upsert' '"/api/atlas/secure-access-members",get(proxy_atlas_literal).put(proxy_atlas_upsert_secure_access_member)'
flat_has '成员关闭' '"/api/atlas/secure-access-members/{member_id}",delete(proxy_atlas_close_secure_access_member)'
flat_has '成员剔除' '"/api/atlas/secure-access-members/{member_id}/exclude",post(proxy_atlas_exclude_secure_access_member)'

echo "② 静态段必须排在 {unit_id} 之前"
unit_at="$(grep -boF '"/api/atlas/secure-access-units/{unit_id}"' "${SRC}" | head -1 | cut -d: -f1)"
for static_path in '/api/atlas/secure-access-units/import-from-business-unit' '/api/atlas/secure-access-units/export'; do
  static_at="$(grep -boF "\"${static_path}\"" "${SRC}" | head -1 | cut -d: -f1)"
  if [[ -n "${static_at}" && -n "${unit_at}" && "${static_at}" -lt "${unit_at}" ]]; then
    ok "${static_path} 在 {unit_id} 之前（偏移 ${static_at} < ${unit_at}）"
  else
    no "${static_path} 必须声明在 {unit_id} 之前（否则被当成 id）"
  fi
done

echo "③ 代理 handler 必须都存在"
for fn in \
  proxy_atlas_create_secure_access_unit \
  proxy_atlas_import_secure_access_unit \
  proxy_atlas_update_secure_access_unit \
  proxy_atlas_retire_secure_access_unit \
  proxy_atlas_pin_secure_access_unit \
  proxy_atlas_upsert_secure_access_member \
  proxy_atlas_close_secure_access_member \
  proxy_atlas_exclude_secure_access_member \
  proxy_atlas_create_secure_access_system \
  proxy_atlas_update_secure_access_system \
  proxy_atlas_retire_secure_access_system; do
  if grep -qF "async fn ${fn}(" "${SRC}"; then ok "${fn}"; else no "缺少 ${fn}"; fi
done

echo "④ 静态路径的 GET 必须挂上（否则读被写路由遮成 405）"
for path in '/api/atlas/secure-access-units' '/api/atlas/secure-access-members'; do
  if [[ "${FLAT}" == *"\"${path}\",get(proxy_atlas_literal)"* ]]; then
    ok "${path} 同时挂了 GET"
  else
    no "${path} 只挂了写方法，读会被 405"
  fi
done

echo "⑤ 契约测试（真路由 + 真写代理）"
if (cd "${ROOT}" && cargo test --test contract secure_access 2>&1 | tail -5); then
  ok 'cargo test --test contract secure_access'
else
  no 'cargo test --test contract secure_access'
fi

echo
printf '通过 %d，失败 %d\n' "${pass}" "${fail}"
[[ ${fail} -eq 0 ]]
