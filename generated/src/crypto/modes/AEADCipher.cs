namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;

/// <summary>
/// A cipher mode that includes authenticated encryption with a streaming mode and optional associated data.
/// </summary>
/// <seealso cref="AeadParameters"/>
/// <remarks>
/// <para>
/// Implementations of this interface may operate in a packet mode (where all input data is buffered and
/// processed during the call to <see cref="IAeadCipher.DoFinal"/>), or in a streaming mode (where output data is
/// incrementally produced with each call to <see cref="IAeadCipher.ProcessByte"/> or
/// <see cref="IAeadCipher.ProcessBytes"/>.
/// </para>
/// This is important to consider during decryption: in a streaming mode, unauthenticated plaintext data
/// may be output prior to the call to <see cref="IAeadCipher.DoFinal"/> that results in an authentication
/// failure. The higher level protocol utilising this cipher must ensure the plaintext data is handled
/// appropriately until the end of data is reached and the entire ciphertext is authenticated.
/// </remarks>
public partial interface IAeadCipher {
	/// <summary>
	/// initialise the underlying cipher. Parameter can either be an AEADParameters or a ParametersWithIV object.
	/// </summary>
	/// <param name="forEncryption">true if we are setting up for encryption, false otherwise.</param>
	/// <param name="params">the necessary parameters for the underlying cipher to be initialised.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the params argument is inappropriate.</remarks>
	void Init(bool forEncryption, ICipherParameters @params);

	/// <summary>Return the name of the algorithm.</summary>
	/// <returns>the algorithm name.</returns>
	string AlgorithmName { get; }

	/// <summary>
	/// Add a single byte to the associated data check.
	/// If the implementation supports it, this will be an online operation and will not retain the associated data.
	/// </summary>
	/// <param name="in">the byte to be processed.</param>
	void ProcessAadByte(byte @in);

	/// <summary>
	/// Add a sequence of bytes to the associated data check.
	/// If the implementation supports it, this will be an online operation and will not retain the associated data.
	/// </summary>
	/// <param name="in">the input byte array.</param>
	/// <param name="inOff">the offset into the in array where the data to be processed starts.</param>
	/// <param name="len">the number of bytes to be processed.</param>
	void ProcessAadBytes(byte[] @in, int inOff, int len);

	/// <summary>encrypt/decrypt a single byte.</summary>
	/// <param name="in">the byte to be processed.</param>
	/// <param name="out">the output buffer the processed byte goes into.</param>
	/// <param name="outOff">the offset into the output byte array the processed data starts at.</param>
	/// <returns>the number of bytes written to out.</returns>
	/// <exception cref="DataLengthException">if the output buffer is too small.</exception>
	int ProcessByte(byte @in, byte[] @out, int outOff);

	/// <summary>process a block of bytes from in putting the result into out.</summary>
	/// <param name="in">the input byte array.</param>
	/// <param name="inOff">the offset into the in array where the data to be processed starts.</param>
	/// <param name="len">the number of bytes to be processed.</param>
	/// <param name="out">the output buffer the processed bytes go into.</param>
	/// <param name="outOff">the offset into the output byte array the processed data starts at.</param>
	/// <returns>the number of bytes written to out.</returns>
	/// <exception cref="DataLengthException">if the output buffer is too small.</exception>
	int ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff);

	/// <summary>Finish the operation either appending or verifying the MAC at the end of the data.</summary>
	/// <param name="out">space for any resulting output data.</param>
	/// <param name="outOff">offset into out to start copying the data at.</param>
	/// <returns>number of bytes written into out.</returns>
	/// <exception cref="InvalidCipherTextException">if the MAC fails to match.</exception>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher is in an inappropriate state.</remarks>
	int DoFinal(byte[] @out, int outOff);

	/// <summary>Return the value of the MAC associated with the last stream processed.</summary>
	/// <value>MAC for plaintext data.</value>
	byte[] Mac { get; }

	/// <summary>
	/// return the size of the output buffer required for a processBytes
	/// an input of len bytes.
	/// </summary>
	/// <param name="len">the length of the input.</param>
	/// <returns>
	/// the space required to accommodate a call to processBytes
	/// with len bytes of input.
	/// </returns>
	/// <remarks>
	/// The returned size may be dependent on the initialisation of this cipher
	/// and may not be accurate once subsequent input data is processed - this method
	/// should be invoked immediately prior to input data being processed.
	/// </remarks>
	int GetUpdateOutputSize(int len);

	/// <summary>
	/// return the size of the output buffer required for a processBytes plus a
	/// doFinal with an input of len bytes.
	/// </summary>
	/// <param name="len">the length of the input.</param>
	/// <returns>
	/// the space required to accommodate a call to processBytes and doFinal
	/// with len bytes of input.
	/// </returns>
	/// <remarks>
	/// The returned size may be dependent on the initialisation of this cipher
	/// and may not be accurate once subsequent input data is processed - this method
	/// should be invoked immediately prior to a call to final processing of input data
	/// and a call to <see cref="IAeadCipher.DoFinal"/>.
	/// </remarks>
	int GetOutputSize(int len);

	/// <summary>
	/// Reset the cipher. After resetting the cipher is in the same state
	/// as it was after the last init (if there was one).
	/// </summary>
	void Reset();
}
