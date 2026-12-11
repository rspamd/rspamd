%%{
  machine content_disposition;

  # https://tools.ietf.org/html/rfc2045#section-5.1

  # RFC 5322 quoted-pair: an escaped character, e.g. "\)" inside a comment
  quoted_pair = "\\" (32..126 | "\t");
  ccontent = ctext | FWS | quoted_pair | '(' @{ fcall balanced_ccontent; };
  balanced_ccontent := ccontent* ')' @{ fret; };
  comment        =   "(" (FWS? ccontent)* FWS? ")";
  CFWS           =   ((FWS? comment)+ FWS?) | FWS;
  qcontent = qtextSMTP | quoted_pairSMTP;
  quoted_string = CFWS?
                  (DQUOTE
                    (((FWS? qcontent)* FWS?) >Quoted_Str_Start %Quoted_Str_End)
                  DQUOTE) CFWS?;
  token = 0x21..0x27 | 0x2a..0x2b | 0x2c..0x2e | 0x30..0x39 | 0x41..0x5a | 0x5e..0x7e;
  value = (quoted_string | (token -- ('"' | 0x3d | utf8_2c | utf8_3c | utf8_4c))+) >Param_Value_Start %Param_Value_End;
  attribute = (quoted_string | (token -- ('"' | '='))+) >Param_Name_Start %Param_Name_End;
  # An empty value (name=;) is none, but for a piece, and the parameters
  # after it are read
  # Comments are allowed between any tokens: name (c) = (c) value
  parameter = (CFWS? attribute CFWS? "=" CFWS? value? CFWS?) %Param_End;

  ietf_token = token+;
  custom_x_token = /x/i "-" token+;
  extension_token = ietf_token | custom_x_token;
  disposition_type = /inline/i %Disposition_Inline | /attachment/i %Disposition_Attachment
    | extension_token >Disposition_Start %Disposition_End;
  disposition_parm = parameter;
  content_disposition = CFWS? disposition_type CFWS? (";" disposition_parm)*;

  prepush {
    if (top >= RSPAMD_RAGEL_MAX_COMMENT_NESTING) {
      /* Too deeply nested comments, bail out instead of growing the stack */
      fbreak;
    }

    if (top >= st_storage.size) {
      gsize _new_size = (top + 1) * 2;
      int *_new_data = realloc (st_storage.data, _new_size * sizeof (int));

      if (_new_data == NULL) {
        /* Keep the old allocation so that it can still be freed */
        fbreak;
      }

      st_storage.size = _new_size;
      st_storage.data = _new_data;
      stack = st_storage.data;
    }
  }
}%%
