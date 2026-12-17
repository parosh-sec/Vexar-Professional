package activescan

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

// --- Insecure deserialization ---------------------------------------------

var deserErrRE = regexp.MustCompile(`(?i)(java\.io\.InvalidClassException|java\.lang\.ClassNotFoundException|__PHP_Incomplete_Class|Cannot deserialize|ObjectInputStream|pickle\.loads|Marshal\.load|BinaryFormatter|CommonsCollections|ysoserial|InvalidCastException|SerializationException)`)

var deserializationCheck = Check{
	ID:        "deserialization",
	Title:     "Insecure deserialization",
	VulnClass: "insecure-deserialization",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxRaw,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "deser", Payloads: firstN(intruder.GetPresetWordlist("deserialization_markers"), 8)},
	},
	Analyze: analyzeDeserialization,
}

func analyzeDeserialization(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if base == nil || base.Flow == nil {
		return nil
	}
	baseBody := bodyOf(base)
	for g, grp := range defs {
		if grp.Role != "deser" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			if m := deserErrRE.FindString(bodyOf(r)); m != "" && deserErrRE.FindString(baseBody) == "" {
				return &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, i),
					Detail: "Deserialization error signature " + strconv.Quote(m) + " elicited by serialized-object probe " + strconv.Quote(r.Payload) + " at " + pt.Location + " parameter '" + pt.Name + "' (absent from baseline)."}
			}
		}
	}
	return nil
}

// --- File upload -----------------------------------------------------------

var dangerousUploadExts = map[string]bool{
	".php": true, ".phtml": true, ".php5": true, ".phar": true,
	".jsp": true, ".jspx": true, ".asp": true, ".aspx": true,
	".shtml": true, ".cgi": true, ".pl": true, ".py": true,
	".sh": true, ".exe": true,
}

// fileUploadCheck sends dangerous filename variants to multipart filename
// points. A finding requires the *exact* dangerous filename echoed back as
// the stored name (benign-extension variants like shell.php.jpg excluded),
// and is tentative by construction: execution depends on server config.
var fileUploadCheck = Check{
	ID:        "file_upload",
	Title:     "File upload bypass (potential)",
	VulnClass: "file-upload",
	Severity:  scanner.Low,
	Contexts:  []intruder.PayloadContext{intruder.CtxMultipart},
	Locations: []string{"multipart"},
	Groups: []ProbeGroup{
		{Level: 1, Role: "upload", Payloads: []string{
			"shell.php", "shell.php.jpg", "shell.PHP", "shell.php5", "shell.phtml", "shell.php%00.jpg",
		}},
	},
	Analyze: analyzeFileUpload,
}

func analyzeFileUpload(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if !strings.HasSuffix(pt.Name, ":filename") {
		return nil
	}
	if base == nil || base.Flow == nil {
		return nil
	}
	baseBody := bodyOf(base)
	for g, grp := range defs {
		if grp.Role != "upload" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			ext := strings.ToLower(path.Ext(strings.SplitN(r.Payload, "%00", 2)[0]))
			if !dangerousUploadExts[ext] {
				continue
			}
			body := bodyOf(r)
			if strings.Contains(body, r.Payload) && !strings.Contains(baseBody, r.Payload) {
				return &Analysis{Found: true, Confidence: "tentative", Evidence: flatIndex(groups, g, i),
					Detail: "Dangerous filename stored at " + pt.Location + " '" + pt.Name + "': upload probe " + strconv.Quote(r.Payload) + " was stored with its executable extension intact (confirm server execution manually)."}
			}
		}
	}
	return nil
}
