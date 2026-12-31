namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>General holding class for a commitment.</summary>
public partial class Commitment {
	private readonly byte[] secret;

	private readonly byte[] commitment;

	/// <summary>Base constructor.</summary>
	/// <param name="secret">an encoding of the secret required to reveal the commitment.</param>
	/// <param name="commitment">an encoding of the sealed commitment.</param>
	public Commitment(byte[] secret, byte[] commitment) {
		this.secret = secret;
		this.commitment = commitment;
	}

	/// <summary>The secret required to reveal the commitment.</summary>
	/// <value>an encoding of the secret associated with the commitment.</value>
	public virtual byte[] Secret {
		get {
			return secret;
		}
	}

	/// <summary>The sealed commitment.</summary>
	/// <returns>an encoding of the sealed commitment.</returns>
	public virtual byte[] GetCommitment() {
		return commitment;
	}
}
