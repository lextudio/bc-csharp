namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>The base interface for implementations of message authentication codes (MACs).</summary>
public partial interface IMac {
	/// <summary>Initialise the MAC.</summary>
	/// <param name="params">the key and other data required by the MAC.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	void Init(ICipherParameters @params);

	/// <summary>Return the name of the algorithm the MAC implements.</summary>
	/// <returns>the name of the algorithm the MAC implements.</returns>
	string AlgorithmName { get; }

	/// <summary>Return the block size for this MAC (in bytes).</summary>
	/// <returns>the block size for this MAC in bytes.</returns>
	int GetMacSize();

	/// <summary>add a single byte to the mac for processing.</summary>
	/// <param name="in">the byte to be processed.</param>
	/// <remarks>Throws <c>IllegalStateException</c> if the MAC is not initialised.</remarks>
	void Update(byte @in);

	/// <param name="in">the array containing the input.</param>
	/// <param name="inOff">the index in the array the data begins at.</param>
	/// <param name="len">the length of the input starting at inOff.</param>
	/// <exception cref="DataLengthException">if there isn't enough data in in.</exception>
	/// <remarks>Throws <c>IllegalStateException</c> if the MAC is not initialised.</remarks>
	void BlockUpdate(byte[] @in, int inOff, int len);

	/// <summary>
	/// Compute the final stage of the MAC writing the output to the out
	/// parameter.
	/// </summary>
	/// <param name="out">the array the MAC is to be output to.</param>
	/// <param name="outOff">the offset into the out buffer the output is to start at.</param>
	/// <exception cref="DataLengthException">if there isn't enough space in out.</exception>
	/// <remarks>
	/// <para>
	/// doFinal leaves the MAC in the same state it was after the last init.</para><para>Throws <c>IllegalStateException</c> if the MAC is not initialised.</para>
	/// </remarks>
	int DoFinal(byte[] @out, int outOff);

	/// <summary>
	/// Reset the MAC. At the end of resetting the MAC should be in the
	/// in the same state it was after the last init (if there was one).
	/// </summary>
	void Reset();
}
