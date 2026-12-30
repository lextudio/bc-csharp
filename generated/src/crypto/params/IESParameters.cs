namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/*
 * parameters for using an integrated cipher in stream mode.
 */
public partial class IesParameters : ICipherParameters {
	private byte[] derivation;

	private byte[] encoding;

	private int macKeySize;

	/*
	 * @param derivation the derivation parameter for the KDF function.
	 * @param encoding the encoding parameter for the KDF function.
	 * @param macKeySize the size of the MAC key (in bits).
	 */
	public IesParameters(byte[] derivation, byte[] encoding, int macKeySize) {
		this.derivation = Arrays.Clone(derivation);
		this.encoding = Arrays.Clone(encoding);
		this.macKeySize = macKeySize;
	}

	public virtual byte[] GetDerivationV() {
		return Arrays.Clone(derivation);
	}

	public virtual byte[] GetEncodingV() {
		return Arrays.Clone(encoding);
	}

	public virtual int MacKeySize {
		get {
			return macKeySize;
		}
	}
}
