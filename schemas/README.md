# Standardized Output Schemas

## 1. `results/hash_table.csv`
```csv
Timestamp,Target_Role,Artifact_Name,Local_Relative_Path,File_Size_Bytes,SHA256_Pre_Acquisition,SHA256_Post_Acquisition,Integrity_Status
```

## 2. `results/allowbackup_result.csv`
```csv
app,package_name,version_name,target_sdk,allow_backup_flag,notes
```

## 3. `results/reconstruction_logs/whatsapp/`
- `wa_contacts.csv`: `jid,number,display_name,wa_name,status,status_timestamp,is_whatsapp_user,status_timestamp_utc`
- `wa_messages.csv`: `msg_id,chat_jid,sender_jid,from_me,timestamp,message_type,text_data,status,media_file_path,media_mime_type,media_size,quoted_text,revoked_key_id,timestamp_utc,direction,forensic_note`
- `wa_calls.csv`: `call_id,peer_jid,from_me,timestamp,video_call,duration,call_result,bytes_transferred,timestamp_utc,direction,call_type,result_label`

## 4. `results/timeline/unified_forensic_timeline.csv`
```csv
timestamp_utc,source_artifact,event_type,actor,summary,sha256
```
