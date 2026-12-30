namespace Org.BouncyCastle.Crypto.Threshold;

using Sharpen;

public partial interface ISplitSecret {
	ISecretShare[] GetSecretShares();

	/*
	 * Recombines secret shares to reconstruct the original secret.
	 *
	 * @return A byte array containing the reconstructed secret.
	 */
	byte[] GetSecret();
}
