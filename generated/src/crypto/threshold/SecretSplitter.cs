namespace Org.BouncyCastle.Crypto.Threshold;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Secret sharing (also called secret splitting) refers to methods for distributing a secret among a group.
/// In this process, no individual holds any intelligible information about the secret.
/// However, when a sufficient number of individuals combine their 'shares', the secret can be reconstructed.
/// </summary>
public partial interface ISecretSplitter {
	/// <summary>
	/// Creates secret shares. The secret will be divided into shares, where the secret has a length of L bytes.
	/// </summary>
	/// <param name="m">A threshold number of shares</param>
	/// <param name="n">Total number of shares</param>
	/// <returns>the n generated secret shares, each L bytes long, any m of which recover the secret.</returns>
	ISplitSecret Split(int m, int n);

	/// <summary>
	/// Creates secret shares from a given secret share. The secret will be divided into shares, where the secret has a length of L bytes.
	/// </summary>
	/// <param name="m">A threshold number of shares</param>
	/// <param name="n">Total number of shares</param>
	/// <returns>
	/// the n generated secret shares, each L bytes long, any m of which recover the secret. The first of them is s.
	/// </returns>
	ISplitSecret SplitAround(ISecretShare s, int m, int n);

	/// <summary>
	/// Creates secret shares from a given secret. The secret will be divided into shares, where the secret has a length of L bytes.
	/// </summary>
	/// <param name="m">A threshold number of shares</param>
	/// <param name="n">Total number of shares</param>
	/// <returns>the n generated secret shares, each L bytes long, any m of which recover the secret.</returns>
	ISplitSecret Resplit(byte[] secret, int m, int n);
}
