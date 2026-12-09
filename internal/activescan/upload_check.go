package activescan

import (
	"bytes"
	"context"
	"fmt"
	"mime"
	"mime/multipart"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// uploadMarker identifies our probe file content in responses.
const uploadMarker = "vexarUploadProbe91"

// uploadSVG is an inert marker payload that executes only when rendered as
// markup: it reports a finding only if the server serves it back as HTML/SVG.
const uploadSVG = `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(document.domain)"><!--` + uploadMarker + `--></svg>`

// checkUpload probes the first file part of a multipart request with an SVG
// containing an event handler and reports stored XSS only when the response
// serves that content back with an executable content type. It never deletes
// or overwrites data: it uploads one uniquely named probe file.
func (r *runner) checkUpload() {
	mediaType, params, err := mime.ParseMediaType(r.req.Header.Get("Content-Type"))
	if err != nil || !strings.HasPrefix(mediaType, "multipart/form-data") || params["boundary"] == "" {
		return
	}
	reader := multipart.NewReader(bytes.NewReader(r.reqBody), params["boundary"])
	var (
		fields   [][2]string
		filePart *multipart.Part
		fileData []byte
	)
	for {
		part, perr := reader.NextPart()
		if perr != nil {
			break
		}
		data := new(bytes.Buffer)
		_, _ = data.ReadFrom(part)
		if part.FileName() != "" && filePart == nil {
			filePart = part
			fileData = data.Bytes()
		} else if part.FileName() == "" {
			fields = append(fields, [2]string{part.FormName(), data.String()})
		}
		_ = part.Close()
	}
	if filePart == nil {
		return
	}

	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, f := range fields {
		_ = w.WriteField(f[0], f[1])
	}
	hdr := make(map[string][]string)
	hdr["Content-Disposition"] = []string{fmt.Sprintf(`form-data; name=%q; filename=%q`, filePart.FormName(), "vexar-probe.svg")}
	hdr["Content-Type"] = []string{"image/svg+xml"}
	part, werr := w.CreatePart(hdr)
	if werr != nil {
		return
	}
	_, _ = part.Write([]byte(uploadSVG))
	_ = w.Close()

	c := r.req.Clone(context.Background())
	c.Header.Set("Content-Type", w.FormDataContentType())
	f := r.dispatch(proxy.SerializeRequest(c, buf.Bytes()), false)
	if f == nil || f.Error != "" {
		return
	}
	body := f.Response.DecodedBodyString()
	if !strings.Contains(body, uploadMarker) {
		return
	}
	ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
	executable := strings.Contains(ct, "html") || strings.Contains(ct, "svg") || strings.Contains(ct, "xml")
	if !executable {
		return
	}
	// The baseline must not already render our marker (it cannot - it is unique).
	r.add(scanner.High,
		"Stored XSS via file upload (SVG served with executable content type)",
		fmt.Sprintf("An uploaded SVG (%q, event handler onload) was served back in the response with Content-Type %q, so the markup executes in the application's origin.", "vexar-probe.svg", ct))
	r.confirm("The uploaded SVG marker was returned by the server with an executable content type.")
	_ = fileData
}
