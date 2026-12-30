namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface IWrapper {
	void Init(bool forWrapping, ICipherParameters param);

	/*
	 * Return the name of the algorithm the wrapper implements.
	 *
	 * @return the name of the algorithm the wrapper implements.
	 */
	string AlgorithmName { get; }

	byte[] Wrap(byte[] @in, int inOff, int inLen);

	byte[] Unwrap(byte[] @in, int inOff, int inLen);
}
