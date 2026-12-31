namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface IWrapper {
	void Init(bool forWrapping, ICipherParameters param);

	/// <summary>Return the name of the algorithm the wrapper implements.</summary>
	/// <returns>the name of the algorithm the wrapper implements.</returns>
	string AlgorithmName { get; }

	byte[] Wrap(byte[] @in, int inOff, int inLen);

	byte[] Unwrap(byte[] @in, int inOff, int inLen);
}
