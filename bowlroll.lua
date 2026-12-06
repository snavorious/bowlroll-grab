local urlparse = require("socket.url")
local http = require("socket.http")
local https = require("ssl.https")
local cjson = require("cjson")

local item_dir = os.getenv("item_dir")
local warc_file_base = os.getenv("warc_file_base")
local session_cookie = os.getenv("BR_SESSION_COOKIE")
local item_map_raw = os.getenv("item_map") or "{}"
local ok_map, item_map = pcall(cjson.decode, item_map_raw)
if not ok_map or type(item_map) ~= "table" then
  item_map = {}
end

local item_type = nil
local item_value = nil
local item_name = nil

local downloaded = {}
local addedtolist = {}
local abortgrab = false
local killgrab = false
local bad_items = {}
local retry_url = false
local tries = 0

local discovered_outlinks = {}

-- JSON numbers decode to Lua numbers and 0 is truthy in Lua, so the API's
-- "next_flag: 0" (no more pages) must be compared explicitly, not used as a
-- boolean.
local function flag_is_set(v)
  return v == 1 or v == true or v == "1"
end

local function is_internal_host(host)
  if not host or host == "" then
    return true
  end
  host = string.lower(host)
  return host == "bowlroll.net" or string.match(host, "%.bowlroll%.net$")
end

local function extract_outlinks(text)
  if not text or text == "" then
    return
  end
  for u in string.gmatch(text, "https?://[^%s<>\"')%]]+") do
    u = string.gsub(u, [=[[%)%.,;:!%?'" ]+$]=], "")
    local host = string.match(u, "^https?://([^/:]+)")
    if host and not is_internal_host(host) then
      discovered_outlinks[u] = true
    end
  end
end
local file_state = {}
local url_item = {}
local aborted_items = {}
local url_tries = {}

abort_item = function(item)
  if not item then
    item = item_name
  end
  if item then
    aborted_items[item] = true
    if item == item_name then
      abortgrab = true
    end
    if not bad_items[item] then
      io.stdout:write("Aborting item " .. tostring(item) .. ".\n")
      io.stdout:flush()
      bad_items[item] = true
    end
  end
end

read_file = function(file)
  if file then
    local f = io.open(file, "rb")
    if not f then
      return nil
    end
    local data = f:read("*all")
    f:close()
    return data
  end
  return nil
end

processed = function(url)
  return downloaded[url] or addedtolist[url] or false
end

local function is_not_a_password(cand)
  local low = string.lower(cand or "")
  local bad = {
    here=true, see=true, refer=true, is=true, are=true, was=true,
    none=true, no=true, system=true, unknown=true, hidden=true,
    protected=true, required=true, needed=true, included=true, same=true,
    given=true, found=true, located=true, written=true,
    who=true, what=true, when=true, where=true, why=true, how=true, which=true,
    a=true, an=true, the=true, ["for"]=true, ["and"]=true, ["or"]=true,
    but=true, nor=true, so=true, yet=true, ["in"]=true, on=true, at=true,
    to=true, of=true, by=true, with=true, from=true, this=true, that=true,
    these=true, those=true, it=true, its=true, you=true, your=true, i=true,
    we=true, they=true, he=true, she=true, him=true, her=true, them=true,
    his=true, their=true, our=true, my=true, me=true, us=true, ["do"]=true,
    does=true, did=true, has=true, have=true, had=true, can=true, could=true,
    will=true, would=true, should=true, must=true, may=true, might=true,
    shall=true, ["if"]=true, than=true, ["then"]=true, also=true, too=true,
    password=true, pass=true, pw=true
  }
  if low == "not" then
    return true
  end
  return bad[low] == true
end

local function extract_public_password(text)
  if not text or text == "" then
    return nil
  end
  local low = string.lower(text)
  if string.find(text, "フォロワー限定", 1, true)
     or string.find(text, "相互フォロワー", 1, true)
     or string.find(text, "限定公開", 1, true)
     or string.find(text, "プライベート", 1, true)
     or string.find(text, "DMで", 1, true)
     or string.find(text, "DMにて", 1, true)
     or string.match(low, "followers?[%s%-]?only") then
    return nil
  end
  local seps = { "%s*:%s*", "%s*：%s*", "%s*=%s*", "%s*→%s*" }
  local colon_prefixes = {
    "[Pp]assword", "[Pp]ass", "[Pp]@[Ss][Ss]", "[Pp][Ww]",
    "パスワード", "解凍パスワード", "DLパス", "ダウンロード鍵",
    "下载密码", "解压密码", "密码", "パス", "DLキー", "DL鍵", "鍵", "キー",
  }
  local labels = {
    "[Pp]assword%s+",
    "[Pp]ass%s+",
    "[Pp][Ww]%s+",
    "パスワード%s+",
    "パスワード　",
    "パスワード「",
  }
  for _, pfx in ipairs(colon_prefixes) do
    for _, sep in ipairs(seps) do
      table.insert(labels, pfx .. sep)
    end
  end
  for _, pat in ipairs(labels) do
    for _, cand, e_idx in string.gmatch(text, "()" .. pat .. "([A-Za-z0-9_/%-]+)()") do
      if #cand >= 3 and #cand <= 30 and not is_not_a_password(cand) then
        local tail = string.match(text, "^([^\n]*)", e_idx) or ""
        if not string.find(tail, "?", 1, true) and not string.find(tail, "？", 1, true) then
          return cand
        end
      end
    end
  end
  return nil
end

find_item = function(url)
  local raw = item_map[url]
  if not raw and string.sub(url, 1, 12) == "item-name://" then
    raw = string.sub(url, 13)
  end
  if raw then
    local itype, val = string.match(raw, "^([^:]+):(%d+)$")
    if (itype == "file" or itype == "user") and val then
      return {["type"] = itype, ["value"] = val, ["raw"] = raw}
    end
  end
  -- Redirect attribution: bowlroll.net 302s "/file/<id>" to "/r18/file/<id>"
  -- for mature files, and "/r18/file/<id>" is never in item_map. This must
  -- run for every URL, not just the first item's URLs: in a 20-item batch,
  -- sub-items 2..N arrive at their redirected URL, and gating this on
  -- `not item_name` attributes them to item 1.
  local fid = string.match(url, "^https?://[%w%-%.]*bowlroll%.net/file/(%d+)")
           or string.match(url, "^https?://[%w%-%.]*bowlroll%.net/r18/file/(%d+)")
  if fid then
    return {["type"] = "file", ["value"] = fid, ["raw"] = "file:" .. fid}
  end
  local uid = string.match(url, "^https?://[%w%-%.]*bowlroll%.net/user/(%d+)")
  if uid then
    return {["type"] = "user", ["value"] = uid, ["raw"] = "user:" .. uid}
  end
  return nil
end

set_item = function(url)
  if url_item[url] then
    local owner = url_item[url]
    if owner ~= item_name then
      item_name = owner
      abortgrab = (aborted_items[owner] == true)
    end
    return
  end
  local found = find_item(url)
  if found then
    item_type = found["type"]
    item_value = found["value"]
    url_item[url] = found["raw"]
    if found["raw"] ~= item_name then
      retry_url = false
      tries = 0
      item_name = found["raw"]
      abortgrab = (aborted_items[item_name] == true)
      print("Archiving item " .. item_name)
    end
  end
end

allowed = function(url, parenturl)
  if not url or string.match(url, "^mailto:") or string.match(url, "^javascript:") then
    return false
  end
  local host = string.match(url, "^https?://([^/:]+)")
  if not host then
    return false
  end
  return true
end

wget.callbacks.download_child_p = function(urlpos, parent, depth, start_url_parsed, iri, verdict, reason)
  return false
end

local function queue_download_check(urls, fid, password)
  local st = file_state[fid]
  if not st or st.tried_dl or not st.csrf or st.csrf == "" then
    return
  end
  st.tried_dl = true
  local body = "csrf_token=" .. urlparse.escape(st.csrf)
  if password and password ~= "" then
    body = body .. "&download_key=" .. urlparse.escape(password)
  end
  local hdrs = {
    ["X-Requested-With"] = "XMLHttpRequest",
    ["Accept"] = "application/json, text/javascript, */*; q=0.01",
    ["Referer"] = st.page_url,
    ["Origin"] = "https://bowlroll.net",
    ["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8",
  }
  if session_cookie and session_cookie ~= "" then
    hdrs["Cookie"] = session_cookie
  end
  local dl_url = "https://bowlroll.net/api/file/" .. fid .. "/download-check"
  url_item[dl_url] = st.owner or item_name
  table.insert(urls, {
    url = dl_url,
    method = "POST",
    body_data = body,
    headers = hdrs,
  })
end

wget.callbacks.get_urls = function(file, url, is_css, iri)
  local urls = {}
  downloaded[url] = true
  local owner = url_item[url] or item_name
  if owner and aborted_items[owner] then
    return urls
  end

  local body = read_file(file)
  if not body or #body == 0 then
    return urls
  end

  local seen = {}
  local function queue_url(u, hdrs)
    if not u or u == "" or seen[u] or processed(u) then
      return
    end
    seen[u] = true
    addedtolist[u] = true
    url_item[u] = owner
    if hdrs then
      table.insert(urls, {url = u, headers = hdrs})
    else
      table.insert(urls, {url = u})
    end
  end

  -- File page (/file/<id> or /r18/file/<id>)
  local fid = string.match(url, "^https?://bowlroll%.net/file/(%d+)$")
           or string.match(url, "^https?://bowlroll%.net/r18/file/(%d+)$")
  if fid then
    extract_outlinks(body)
    local og_img = string.match(body, '<meta property="og:image" content="([^"]*)"')
    if og_img and og_img ~= "" then
      queue_url(og_img)
    end
    local init_attrs = string.match(body, '<div class="file" id="initialize"([^>]*)>') or ""
    local csrf = string.match(init_attrs, 'data%-csrf_token="([^"]*)"') or ""
    local dl_key = string.match(init_attrs, 'data%-download_key="([^"]*)"') or "false"
    local uid = string.match(init_attrs, 'data%-user_id="([^"]*)"')
    file_state[fid] = {
      csrf = csrf,
      needs_key = (dl_key == "true"),
      user_id = uid,
      page_url = url,
      owner = owner,
      tried_dl = false,
      checked_user_msg = false,
    }
    queue_url("https://bowlroll.net/api/file/" .. fid .. "/message")
    queue_url("https://bowlroll.net/api/file/" .. fid .. "/tags")
    queue_url("https://bowlroll.net/api/file/" .. fid .. "/into-files")
    queue_url("https://bowlroll.net/api/file/" .. fid .. "/comments?page=1")
    if not file_state[fid].needs_key and csrf ~= "" then
      queue_download_check(urls, fid, nil)
    end
    return urls
  end

  -- /api/file/<id>/message
  local mfid = string.match(url, "^https?://bowlroll%.net/api/file/(%d+)/message$")
  if mfid and file_state[mfid] then
    local ok, data = pcall(cjson.decode, body)
    if ok and type(data) == "table" then
      extract_outlinks(data["message"])
      if file_state[mfid].needs_key and not file_state[mfid].tried_dl then
        local pw = extract_public_password(data["message"])
        if pw then
          queue_download_check(urls, mfid, pw)
        elseif file_state[mfid].user_id and not file_state[mfid].checked_user_msg then
          file_state[mfid].checked_user_msg = true
          queue_url("https://bowlroll.net/api/user/" .. file_state[mfid].user_id .. "/message")
        end
      end
    end
    return urls
  end

  -- /api/file/<id>/comments?page=<N>
  local cfid, cpage = string.match(url, "^https?://bowlroll%.net/api/file/(%d+)/comments%?page=(%d+)$")
  if cfid and cpage then
    local ok, data = pcall(cjson.decode, body)
    if ok and type(data) == "table" then
      if type(data["comments"]) == "table" then
        for _, c in ipairs(data["comments"]) do
          if type(c) == "table" then
            extract_outlinks(c["comment"])
            if file_state[cfid] and file_state[cfid].needs_key and not file_state[cfid].tried_dl then
              local pw = extract_public_password(c["comment"])
              if pw then
                queue_download_check(urls, cfid, pw)
              end
            end
          end
        end
      end
      local p = tonumber(cpage)
      if flag_is_set(data["next_flag"]) and p and p < 2000 then
        queue_url("https://bowlroll.net/api/file/" .. cfid .. "/comments?page=" .. tostring(p + 1))
      end
    end
    return urls
  end

  -- /api/user/<uid>/message (password fallback if file_state references this uid)
  local muid = string.match(url, "^https?://bowlroll%.net/api/user/(%d+)/message$")
  if muid then
    local ok, data = pcall(cjson.decode, body)
    if ok and type(data) == "table" then
      extract_outlinks(data["message"])
      local pw = extract_public_password(data["message"])
      if pw then
        for fid_k, st in pairs(file_state) do
          if st.user_id == muid and st.needs_key and not st.tried_dl then
            queue_download_check(urls, fid_k, pw)
          end
        end
      end
    end
    return urls
  end

  -- /api/file/<id>/download-check
  local dfid = string.match(url, "^https?://bowlroll%.net/api/file/(%d+)/download%-check$")
  if dfid then
    local ok, data = pcall(cjson.decode, body)
    if ok and type(data) == "table" and data["status"] == "success" and data["url"] then
      if session_cookie and session_cookie ~= "" then
        queue_url(data["url"], {["Cookie"] = session_cookie})
      else
        queue_url(data["url"])
      end
    end
    return urls
  end

  -- User profile page (/user/<id>)
  local uid = string.match(url, "^https?://bowlroll%.net/user/(%d+)$")
  if uid then
    local og_img = string.match(body, '<meta property="og:image" content="([^"]*)"')
    if og_img and og_img ~= "" then
      queue_url(og_img)
    end
    local init_attrs = string.match(body, '<div class="user" id="initialize"([^>]*)>') or ""
    local r18 = string.match(init_attrs, 'data%-r18_flag="([^"]*)"') == "true"
    local prefix = r18 and "/r18" or ""
    queue_url("https://bowlroll.net/api/user/" .. uid .. "/message")
    queue_url("https://bowlroll.net/api" .. prefix .. "/user/" .. uid .. "/latest-files")
    queue_url("https://bowlroll.net/api" .. prefix .. "/user/" .. uid .. "/displayed-files?page=1")
    return urls
  end

  -- /api/r18/user/<id>/displayed-files?page=<N> or /api/user/<id>/displayed-files?page=<N>
  local prefix_d = ""
  local duid, dpage = string.match(url, "^https?://bowlroll%.net/api/r18/user/(%d+)/displayed%-files%?page=(%d+)$")
  if duid then
    prefix_d = "/r18"
  else
    duid, dpage = string.match(url, "^https?://bowlroll%.net/api/user/(%d+)/displayed%-files%?page=(%d+)$")
  end
  if duid and dpage then
    local ok, data = pcall(cjson.decode, body)
    if ok and type(data) == "table" and flag_is_set(data["next_flag"]) then
      local p = tonumber(dpage)
      if p and p < 2000 then
        queue_url("https://bowlroll.net/api" .. (prefix_d or "") .. "/user/" .. duid .. "/displayed-files?page=" .. tostring(p + 1))
      end
    end
  end

  return urls
end

wget.callbacks.write_to_warc = function(url, http_stat)
  local status_code = http_stat["statcode"]
  local url_str = url["url"]
  set_item(url_str)
  local owner = url_item[url_str] or item_name
  if not owner then
    abort_item()
    return false
  end
  if aborted_items[owner] then
    return false
  end

  if string.match(url_str, "/errors/404%.html$") or string.match(url_str, "/file/deleted$") then
    retry_url = false
    return false
  end
  if status_code == 404 or status_code == 410 then
    retry_url = false
    return false
  end
  if status_code == 429 or status_code >= 500 or status_code == 0 then
    retry_url = true
    return false
  end
  if status_code == 403 and string.match(url_str, "/download%-check$") then
    retry_url = false
    return true
  end
  if status_code ~= 200 then
    return false
  end

  retry_url = false
  url_tries[url_str] = 0
  return true
end

wget.callbacks.httploop_result = function(url, err, http_stat)
  local status_code = http_stat["statcode"]
  local url_str = url["url"]
  if killgrab then
    return wget.actions.ABORT
  end
  if string.sub(url_str, 1, 12) == "item-name://" then
    set_item(url_str)
    return wget.actions.EXIT
  end
  set_item(url_str)
  local owner = url_item[url_str] or item_name
  if owner and aborted_items[owner] then
    abort_item(owner)
    return wget.actions.EXIT
  end
  if retry_url or status_code == 0 or status_code == 429 or status_code >= 500 then
    retry_url = false
    local t = (url_tries[url_str] or 0) + 1
    url_tries[url_str] = t
    tries = t
    if t > 5 then
      url_tries[url_str] = 0
      tries = 0
      abort_item(owner)
      return wget.actions.EXIT
    end
    local sleep_time = math.max(2, math.random(
      math.floor(math.pow(2, t - 0.5)),
      math.floor(math.pow(2, t))
    ))
    os.execute("sleep " .. sleep_time)
    return wget.actions.CONTINUE
  end
  downloaded[url_str] = true
  url_tries[url_str] = 0
  tries = 0
  return wget.actions.NOTHING
end

wget.callbacks.finish = function(start_time, end_time, wall_time, numurls, total_downloaded_bytes, total_multi_items)
  local bad_items_file = item_dir .. "/" .. warc_file_base .. "_bad-items.txt"
  local f = io.open(bad_items_file, "w")
  if f then
    for k, _ in pairs(bad_items) do
      f:write(k .. "\n")
    end
    f:close()
  end

  local urls_key = os.getenv("BR_URLS_BACKFEED_KEY")
  if urls_key and urls_key ~= "" then
    local payload = nil
    local count = 0
    for item, _ in pairs(discovered_outlinks) do
      payload = payload and (payload .. "\0" .. item) or item
      count = count + 1
      if count == 1000 then
        https.request("https://legacy-api.arpa.li/backfeed/legacy/" .. urls_key, payload .. "\0")
        payload = nil
        count = 0
      end
    end
    if payload then
      https.request("https://legacy-api.arpa.li/backfeed/legacy/" .. urls_key, payload .. "\0")
    end
  end
end

wget.callbacks.before_exit = function(exit_status, exit_status_string)
  if killgrab then
    return wget.exits.IO_FAIL
  end
  return exit_status
end
