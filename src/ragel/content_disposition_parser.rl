%%{
  machine content_type_parser;
  alphtype unsigned char;

  action Disposition_Start {
  }

  action Disposition_End {
  }

  action Disposition_Inline {
    cd->type = RSPAMD_CT_INLINE;
  }

  action Disposition_Attachment {
    cd->type = RSPAMD_CT_ATTACHMENT;
  }

  action Param_Name_Start {
    qstart = NULL;
    qend = NULL;
    pname_start = p;
    pname_end = NULL;
    value_seen = FALSE;
  }

  action Param_Name_End {
    if (qstart) {
      pname_start = qstart;
    }
    if (qend && qend >= qstart) {
      pname_end = qend;
    }
    else if (p >= pname_start) {
      pname_end = p;
    }
    qstart = NULL;
    qend = NULL;
  }


  action Param_Value_Start {
    qstart = NULL;
    qend = NULL;
    value_seen = TRUE;

    if (pname_end) {
      pvalue_start = p;
      pvalue_end = NULL;
    }
  }


  action Param_Value_End {
    if (pname_end) {
      gboolean quoted = FALSE;

      if (qstart) {
        pvalue_start = qstart;
      }
      if (qend && qend >= qstart) {
        pvalue_end = qend;
        quoted = qstart != NULL;
      }
      else if (p >= pvalue_start) {
        pvalue_end = p;
      }
      qstart = NULL;
      qend = NULL;

      /*
       * An empty quoted piece of an RFC 2231 value (name*1="") is a piece,
       * which readers join past: dropped, it would end the pieces there.
       * Other empty values (name*="", name="") are no value, as before
       */
      const unsigned char *star = pname_end > pname_start ?
        memchr (pname_start, '*', pname_end - pname_start) : NULL;

      if (pvalue_end && pname_end > pname_start &&
          (pvalue_end > pvalue_start ||
           (quoted && star != NULL && star + 1 < pname_end && g_ascii_isdigit (star[1])))) {
        rspamd_content_disposition_add_param (pool, cd, pname_start, pname_end, pvalue_start, pvalue_end);
      }
    }

    pname_start = NULL;
    pname_end = NULL;
    pvalue_start = NULL;
    pvalue_end = NULL;
    qend = NULL;
    qstart = NULL;
  }

  action Param_End {
    /*
     * An empty unquoted piece of an RFC 2231 value (name*1=;) is a piece,
     * which readers join past, as an empty quoted one
     */
    if (!value_seen && pname_start && pname_end && pname_end > pname_start) {
      const unsigned char *star = memchr (pname_start, '*', pname_end - pname_start);

      if (star != NULL && star + 1 < pname_end && g_ascii_isdigit (star[1])) {
        rspamd_content_disposition_add_param (pool, cd, pname_start, pname_end, p, p);
      }
    }

    value_seen = FALSE;
  }

  action Quoted_Str_Start {
    qstart = p;
    qend = NULL;
  }

  action Quoted_Str_End {
    if (qstart) {
      qend = p;
    }
  }

  include smtp_base "smtp_base.rl";
  include content_disposition "content_disposition.rl";

  main := content_disposition;
  # Where the parser goes on after a parameter that it cannot read
  disposition_params := (";" disposition_parm)*;

}%%

#include "smtp_parsers.h"
#include "content_type.h"

%% write data;

gboolean
rspamd_content_disposition_parser (const char *data, size_t len, struct rspamd_content_disposition *cd, rspamd_mempool_t *pool)
{
  const unsigned char *p = data, *pe = data + len, *eof, *qstart = NULL, *qend = NULL,
    *pname_start = NULL, *pname_end = NULL, *pvalue_start = NULL, *pvalue_end = NULL;
  gboolean value_seen = FALSE;
  int cs, *stack = NULL;
  gsize top = 0;
  struct _ragel_st_storage {
    int *data;
    gsize size;
  } st_storage;

  memset (&st_storage, 0, sizeof (st_storage));
  memset (cd, 0, sizeof (*cd));
  eof = pe;

  %% write init;

  for (;;) {
    %% write exec;

    if (p >= pe || cs != %%{ write error; }%%) {
      break;
    }

    /*
     * A parameter that cannot be read must not hide the ones after it, as
     * readers find them: `foo; filename=a.exe'. Each round starts at a `;'
     * after the previous one, so this is linear
     */
    const unsigned char *semi = memchr (p, ';', pe - p);

    if (semi == NULL) {
      break;
    }

    p = semi;
    cs = content_type_parser_en_disposition_params;
    top = 0;
    qstart = NULL;
    qend = NULL;
    pname_start = NULL;
    pname_end = NULL;
    pvalue_start = NULL;
    pvalue_end = NULL;
    value_seen = FALSE;
  }

  if (st_storage.data) {
    free (st_storage.data);
  }

  return cd->attrs != NULL || cd->type != RSPAMD_CT_UNKNOWN;
}
