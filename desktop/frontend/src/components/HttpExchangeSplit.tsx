import RawMessage from "./RawMessage";
import ResizableSplit from "./ResizableSplit";

export interface HttpExchangeSplitProps {
  requestRaw: string;
  responseRaw?: string;
  error?: string;
  urlHint?: string;
  hostHint?: string;
  schemeHint?: string;
  flowId?: number;
  reqRawBase64?: string;
  respRawBase64?: string;
  isBinaryReq?: boolean;
  isBinaryResp?: boolean;
  respHeaders?: Record<string, string>;
  mime?: string;
  previewNote?: string;
  requestTitle?: string;
  responseTitle?: string;
  responsePlaceholder?: string;
  viewMode?: "split" | "request" | "response";
  storageKey?: string;
}

/**
 * Shared Request / Response RawMessage dual inspector used consistently across
 * History, Site Map, Crawler, Content Discovery, Intruder, and Scanner.
 */
export default function HttpExchangeSplit({
  requestRaw,
  responseRaw = "",
  error,
  urlHint,
  hostHint,
  schemeHint,
  flowId,
  reqRawBase64,
  respRawBase64,
  isBinaryReq,
  isBinaryResp,
  respHeaders,
  mime,
  previewNote,
  requestTitle = "Request",
  responseTitle = "Response",
  responsePlaceholder = "No response captured.",
  viewMode = "split",
  storageKey,
}: HttpExchangeSplitProps) {
  const reqNode = (
    <RawMessage
      key="request"
      title={requestTitle}
      messageKind="request"
      allowHeadersMode
      urlHint={urlHint}
      hostHint={hostHint}
      schemeHint={schemeHint}
      flowId={flowId || undefined}
      value={requestRaw}
      rawBase64={reqRawBase64}
      isBinary={isBinaryReq}
    />
  );

  const respNode = (
    <RawMessage
      key="response"
      title={responseTitle}
      messageKind="response"
      allowHeadersMode
      allowPreviewMode
      headersMap={respHeaders}
      mime={mime}
      previewNote={previewNote}
      urlHint={urlHint}
      hostHint={hostHint}
      schemeHint={schemeHint}
      flowId={flowId || undefined}
      value={responseRaw || (error ? `Error: ${error}` : "")}
      rawBase64={error ? undefined : respRawBase64}
      isBinary={error ? false : isBinaryResp}
      placeholder={responsePlaceholder}
    />
  );

  if (viewMode === "request") {
    return <div className="split-v" style={{ flex: 1, minHeight: 0 }}>{reqNode}</div>;
  }
  if (viewMode === "response") {
    return <div className="split-v" style={{ flex: 1, minHeight: 0 }}>{respNode}</div>;
  }

  if (storageKey) {
    return (
      <div className="http-exchange-frame">
      <ResizableSplit
        direction="horizontal"
        storageKey={storageKey}
        initialSize={50}
        minSize={22}
        maxSize={78}
        separatorLabel="Resize request and response editors"
        first={reqNode}
        second={respNode}
      />
      </div>
    );
  }

  return (
    <div className="split-h http-exchange-frame">
      {reqNode}
      <div className="divider" />
      {respNode}
    </div>
  );
}
