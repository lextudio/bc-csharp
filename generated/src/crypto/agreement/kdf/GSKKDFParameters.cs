namespace Org.BouncyCastle.Crypto.Agreement.Kdf;

using Org.BouncyCastle.Sharpen;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;

/*
 * BSI Key Derivation Function Parameters for Session Keys (see BSI-TR-03111 Section 4.3.3)
 */
public partial class GskkdfParameters : IDerivationParameters {
	private readonly byte[] z;

	private readonly int startCounter;

	private readonly byte[] nonce;

	public GskkdfParameters(byte[] z, int startCounter) : this(z, startCounter, null) {
	}

	public GskkdfParameters(byte[] z, int startCounter, byte[] nonce) {
		this.z = z;
		this.startCounter = startCounter;
		this.nonce = nonce;
	}

	public virtual byte[] GetZ() {
		return z;
	}

	public virtual int GetStartCounter() {
		return startCounter;
	}

	public virtual byte[] GetNonce() {
		return nonce;
	}
}
