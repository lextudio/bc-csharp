namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Exception thrown by a stateful signature algorithm when the private key counter is exhausted.
 *
 * @deprecated use org.bouncycastle.crypto.ExhaustedPrivateKeyException instead. This class now
 * extends it, so a catch of the replacement catches this one as well.
 */
public partial class ExhaustedPrivateKeyException : global::Org.BouncyCastle.Crypto.ExhaustedPrivateKeyException {
	public ExhaustedPrivateKeyException(string msg) : base(msg) {
	}
}
