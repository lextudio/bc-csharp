namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IDsa = Org.BouncyCastle.Crypto.IDsa;
using IDsaExt = Org.BouncyCastle.Crypto.IDsaExt;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;

public partial class DsaDigestSigner : ISigner {
	private readonly IDsa dsa;

	private readonly IDigest digest;

	private readonly IDsaEncoding encoding;

	private bool forSigning;

	public DsaDigestSigner(IDsa dsa, IDigest digest) {
		this.dsa = dsa;
		this.digest = digest;
		this.encoding = StandardDsaEncoding.Instance;
	}

	public DsaDigestSigner(IDsaExt dsa, IDigest digest, IDsaEncoding encoding) {
		this.dsa = dsa;
		this.digest = digest;
		this.encoding = encoding;
	}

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
			throw new System.ArgumentException("Signing Requires Private Key.");
		}
		if (!forSigning && k.IsPrivate) {
			throw new System.ArgumentException("Verification Requires Public Key.");
		}
		Reset();
		dsa.Init(forSigning, parameters);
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
	/// Generate a signature for the message we've been loaded with using
	/// the key we were initialised with.
	/// </summary>
	public virtual byte[] GenerateSignature() {
		if (!forSigning) {
			throw new System.InvalidOperationException("DSADigestSigner not initialised for signature generation.");
		}
		byte[] hash = new byte[digest.GetDigestSize()];
		digest.DoFinal(hash, 0);
		BigInteger[] sig = dsa.GenerateSignature(hash);
		try {
			return encoding.Encode(Order, sig[0], sig[1]);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw Exceptions.IllegalStateException("unable to encode signature", e);
		}
	}

	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning) {
			throw new System.InvalidOperationException("DSADigestSigner not initialised for verification");
		}
		byte[] hash = new byte[digest.GetDigestSize()];
		digest.DoFinal(hash, 0);
		try {
			BigInteger[] sig = encoding.Decode(Order, signature);
			return dsa.VerifySignature(hash, sig[0], sig[1]);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			return false;
		}
	}

	public virtual void Reset() {
		digest.Reset();
	}

	protected virtual BigInteger Order {
		get {
			return dsa is IDsaExt ? ((IDsaExt)dsa).Order : null;
		}
	}
}
