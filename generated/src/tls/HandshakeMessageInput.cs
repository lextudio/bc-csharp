namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using TlsHash = Org.BouncyCastle.Tls.Crypto.TlsHash;

public partial class HandshakeMessageInput : ByteArrayInputStream {
	internal HandshakeMessageInput(byte[] buf, int offset, int length) : base(buf, offset, length) {
	}

	public override bool MarkSupported() {
		return false;
	}

	public override void Mark(int readAheadLimit) {
		throw new System.NotSupportedException();
	}

	/*
	 * A copy of this message (from its mark to its end) over a fresh buffer, for holding beyond the
	 * lifetime of the record buffer this one may be a view of.
	 */
	internal virtual HandshakeMessageInput Copy() {
		return new HandshakeMessageInput(Arrays.CopyOfRange(buf, mark, count), 0, count - mark);
	}

	public virtual void UpdateHash(TlsHash hash) {
		hash.Update(buf, mark, count - mark);
	}

	internal virtual void UpdateHashPrefix(TlsHash hash, int bindersSize) {
		hash.Update(buf, mark, count - mark - bindersSize);
	}

	internal virtual void UpdateHashSuffix(TlsHash hash, int bindersSize) {
		hash.Update(buf, count - bindersSize, bindersSize);
	}
}
