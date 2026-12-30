namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Implemented by packets written as headers followed by
 * a stream of data.
 */
public partial interface IBcpgHeaderObject {
	/*
	 * Return the header type.
	 *
	 * @return header type code
	 */
	int GetType();

	void Encode(BcpgOutputStream bcpgOut);
}
