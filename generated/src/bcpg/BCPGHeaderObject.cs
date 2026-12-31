namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Implemented by packets written as headers followed by
/// a stream of data.
/// </summary>
public partial interface IBcpgHeaderObject {
	/// <summary>Return the header type.</summary>
	/// <returns>header type code</returns>
	int GetType();

	void Encode(BcpgOutputStream bcpgOut);
}
