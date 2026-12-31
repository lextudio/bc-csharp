namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>parameters for using an integrated cipher in stream mode.</summary>
public partial class IesParameters : ICipherParameters {
	private byte[] derivation;

	private byte[] encoding;

	private int macKeySize;

	/// <param name="derivation">the derivation parameter for the KDF function.</param>
	/// <param name="encoding">the encoding parameter for the KDF function.</param>
	/// <param name="macKeySize">the size of the MAC key (in bits).</param>
	public IesParameters(byte[] derivation, byte[] encoding, int macKeySize) {
		this.derivation = Arrays.Clone(derivation);
		this.encoding = Arrays.Clone(encoding);
		this.macKeySize = macKeySize;
	}

	public virtual byte[] DerivationV {
		get {
			return Arrays.Clone(derivation);
		}
	}

	public virtual byte[] EncodingV {
		get {
			return Arrays.Clone(encoding);
		}
	}

	public virtual int MacKeySize {
		get {
			return macKeySize;
		}
	}
}
