namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;

public partial class IesWithCipherParameters : IesParameters {
	private int cipherKeySize;

	/// <param name="derivation">the derivation parameter for the KDF function.</param>
	/// <param name="encoding">the encoding parameter for the KDF function.</param>
	/// <param name="macKeySize">the size of the MAC key (in bits).</param>
	/// <param name="cipherKeySize">the size of the associated Cipher key (in bits).</param>
	public IesWithCipherParameters(byte[] derivation, byte[] encoding, int macKeySize, int cipherKeySize) : base(derivation, encoding, macKeySize) {
		this.cipherKeySize = cipherKeySize;
	}

	public virtual int CipherKeySize {
		get {
			return cipherKeySize;
		}
	}
}
