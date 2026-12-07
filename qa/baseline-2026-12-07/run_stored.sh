#!/usr/bin/env bash
# WebProbe on the stored-input rows with their retrieval pages in the same batch.
cd "$(dirname "$0")"; B=http://127.0.0.1:3011
U=("$B/st/feedback?message=seed" "$B/st/feedback/list" "$B/st/account/password?password=seed" "$B/st/account/activity" "$B/st/profile/nickname?nickname=seed" "$B/st/profile/card" "$B/st/support/ticket?subject=seed" "$B/st/support/tickets" "$B/st/note?text=seed" "$B/st/notes" "$B/st/theme?accent=seed" "$B/st/theme/page" "$B/st/bookmark?destination=seed" "$B/st/bookmarks" "$B/st/bookmark/safe?destination=seed" "$B/st/bookmarks/safe" "$B/st/form?endpoint=seed" "$B/st/forms" "$B/st/form/safe?endpoint=seed" "$B/st/forms/safe" "$B/st/widget?ref=seed" "$B/st/widgets" "$B/st/widget/safe?ref=seed" "$B/st/widgets/safe" "$B/comment?comment=seed" "$B/comments" "$B/frag/comments?comment=hello" "$B/frag/comments/page" "$B/safe/frag/comments?comment=hello" "$B/nullbyte/comments?comment=hello" "$B/safe/nullbyte/comments?comment=hello")
${1:-./webprobe-headless} --data-dir "$PWD/wp-data-stored" scan "${U[@]}" --report "$PWD/stored-report.xml" > stored-scan.log 2>&1
echo "exit=$?" > stored-status.txt
