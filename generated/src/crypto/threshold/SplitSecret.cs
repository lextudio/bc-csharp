namespace Org.BouncyCastle.Crypto.Threshold;

using Org.BouncyCastle.Sharpen;

public partial interface ISplitSecret {
	ISecretShare[] GetSecretShares();

	/// <summary>Recombines secret shares to reconstruct the original secret.</summary>
	/// <value>A byte array containing the reconstructed secret.</value>
	byte[] Secret { get; }
}
