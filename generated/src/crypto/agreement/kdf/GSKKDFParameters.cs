namespace Org.BouncyCastle.Crypto.Agreement.Kdf;

using Org.BouncyCastle.Sharpen;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;

/// <summary>BSI Key Derivation Function Parameters for Session Keys (see BSI-TR-03111 Section 4.3.3)</summary>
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

	public virtual byte[] Z {
		get {
			return z;
		}
	}

	public virtual int StartCounter {
		get {
			return startCounter;
		}
	}

	public virtual byte[] Nonce {
		get {
			return nonce;
		}
	}
}
