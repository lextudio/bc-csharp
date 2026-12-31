namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>this does your basic RSA algorithm.</summary>
public partial class RsaEngine : IAsymmetricBlockCipher {
	private RsaCoreEngine core;

	/// <summary>initialise the RSA engine.</summary>
	/// <param name="forEncryption">true if we are encrypting, false otherwise.</param>
	/// <param name="param">the necessary RSA key parameters.</param>
	public virtual void Init(bool forEncryption, ICipherParameters param) {
		if (core == null) {
			core = new RsaCoreEngine();
		}
		core.Init(forEncryption, param);
	}

	/// <summary>
	/// Return the maximum size for an input block to this engine.
	/// For RSA this is always one byte less than the key size on
	/// encryption, and the same length as the key size on decryption.
	/// </summary>
	/// <value>maximum size for an input block.</value>
	public virtual int InputBlockSize {
		get {
			return core.InputBlockSize;
		}
	}

	/// <summary>
	/// Return the maximum size for an output block to this engine.
	/// For RSA this is always one byte less than the key size on
	/// decryption, and the same length as the key size on encryption.
	/// </summary>
	/// <value>maximum size for an output block.</value>
	public virtual int OutputBlockSize {
		get {
			return core.OutputBlockSize;
		}
	}

	/// <summary>Process a single block using the basic RSA algorithm.</summary>
	/// <param name="in">the input array.</param>
	/// <param name="inOff">the offset into the input buffer where the data starts.</param>
	/// <param name="inLen">the length of the data to be processed.</param>
	/// <returns>the result of the RSA process.</returns>
	/// <exception cref="DataLengthException">the input block is too large.</exception>
	public virtual byte[] ProcessBlock(byte[] @in, int inOff, int inLen) {
		if (core == null) {
			throw new System.InvalidOperationException("RSA engine not initialised");
		}
		return core.ConvertOutput(core.ProcessBlock(core.ConvertInput(@in, inOff, inLen)));
	}
}
