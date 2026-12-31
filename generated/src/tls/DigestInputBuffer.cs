namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;
using ITlsHash = Org.BouncyCastle.Tls.Crypto.ITlsHash;

internal partial class DigestInputBuffer : ByteArrayOutputStream {
	internal virtual void UpdateDigest(ITlsHash d) {
		d.Update(this.buf, 0, count);
	}

	internal virtual void CopyInputTo(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		// NOTE: Copy data since the output here may be under control of external code.
		Streams.PipeAll(new ByteArrayInputStream(buf, 0, count), output_);
	}
}
