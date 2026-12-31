namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;

public partial class GenericSigner : ISigner {
	private readonly IAsymmetricBlockCipher engine;

	private readonly IDigest digest;

	private bool forSigning;

	public GenericSigner(IAsymmetricBlockCipher engine, IDigest digest) {
		this.engine = engine;
		this.digest = digest;
	}

	/// <summary>initialise the signer for signing or verification.</summary>
	/// <param name="forSigning">true if for signing, false otherwise</param>
	/// <param name="parameters">necessary parameters.</param>
	public virtual void Init(bool forSigning, ICipherParameters parameters) {
		this.forSigning = forSigning;
		AsymmetricKeyParameter k;
		if (parameters is ParametersWithRandom) {
			k = (AsymmetricKeyParameter)((ParametersWithRandom)parameters).Parameters;
		}
		else {
			k = (AsymmetricKeyParameter)parameters;
		}
		if (forSigning && !k.IsPrivate) {
			throw new System.ArgumentException("signing requires private key");
		}
		if (!forSigning && k.IsPrivate) {
			throw new System.ArgumentException("verification requires public key");
		}
		Reset();
		engine.Init(forSigning, parameters);
	}

	/// <summary>update the internal digest with the byte b</summary>
	public virtual void Update(byte input) {
		digest.Update(input);
	}

	/// <summary>update the internal digest with the byte array in</summary>
	public virtual void BlockUpdate(byte[] input, int inOff, int length) {
		digest.BlockUpdate(input, inOff, length);
	}

	/// <summary>
	/// Generate a signature for the message we've been loaded with using the key
	/// we were initialised with.
	/// </summary>
	public virtual byte[] GenerateSignature() {
		if (!forSigning) {
			throw new System.InvalidOperationException("GenericSigner not initialised for signature generation.");
		}
		byte[] hash = new byte[digest.GetDigestSize()];
		digest.DoFinal(hash, 0);
		return engine.ProcessBlock(hash, 0, hash.Length);
	}

	/// <summary>
	/// return true if the internal state represents the signature described in
	/// the passed in array.
	/// </summary>
	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning) {
			throw new System.InvalidOperationException("GenericSigner not initialised for verification");
		}
		byte[] hash = new byte[digest.GetDigestSize()];
		digest.DoFinal(hash, 0);
		try {
			byte[] sig = engine.ProcessBlock(signature, 0, signature.Length);
			// Extend with leading zeroes to match the digest size, if necessary.
			if (sig.Length < hash.Length) {
				byte[] tmp = new byte[hash.Length];
				JavaSystem.Arraycopy(sig, 0, tmp, tmp.Length - sig.Length, sig.Length);
				sig = tmp;
			}
			return Arrays.ConstantTimeAreEqual(sig, hash);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			return false;
		}
	}

	public virtual void Reset() {
		digest.Reset();
	}
}
