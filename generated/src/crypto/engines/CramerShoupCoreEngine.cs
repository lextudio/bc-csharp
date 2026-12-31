namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CramerShoupKeyParameters = Org.BouncyCastle.Crypto.Parameters.CramerShoupKeyParameters;
using CramerShoupPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.CramerShoupPrivateKeyParameters;
using CramerShoupPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.CramerShoupPublicKeyParameters;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// Essentially the Cramer-Shoup encryption / decryption algorithms according to
/// "A practical public key cryptosystem provably secure against adaptive chosen ciphertext attack." (Crypto 1998)
/// </summary>
public partial class CramerShoupCoreEngine {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private CramerShoupKeyParameters key;

	private SecureRandom random;

	private bool forEncryption;

	private byte[] label = null;

	/// <summary>initialise the CramerShoup engine.</summary>
	/// <param name="forEncryption">whether this engine should encrypt or decrypt</param>
	/// <param name="param">the necessary CramerShoup key parameters.</param>
	/// <param name="label">the label for labelled CS as <c>String</c></param>
	public virtual void Init(bool forEncryption, ICipherParameters param, string label) {
		Init(forEncryption, param);
		this.label = Strings.ToUtf8ByteArray(label);
	}

	/// <summary>initialise the CramerShoup engine.</summary>
	/// <param name="forEncryption">whether this engine should encrypt or decrypt</param>
	/// <param name="param">the necessary CramerShoup key parameters.</param>
	public virtual void Init(bool forEncryption, ICipherParameters param) {
		SecureRandom providedRandom = null;
		if (param is ParametersWithRandom) {
			ParametersWithRandom rParam = (ParametersWithRandom)param;
			key = (CramerShoupKeyParameters)rParam.Parameters;
			providedRandom = rParam.Random;
		}
		else {
			key = (CramerShoupKeyParameters)param;
		}
		// randomness is needed on both paths now: decryption blinds its private exponents
		this.random = InitSecureRandom(true, providedRandom);
		this.forEncryption = forEncryption;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("CramerShoup", ConstraintUtils.BitsOfSecurityFor(key.GetParameters().P), key, Utils.GetPurpose(forEncryption)));
	}

	/// <summary>
	/// Return the maximum size for an input block to this engine. For Cramer
	/// Shoup this is always one byte less than the key size on encryption, and
	/// the same length as the key size on decryption.
	/// TODO: correct?
	/// </summary>
	/// <value>maximum size for an input block.</value>
	public virtual int InputBlockSize {
		get {
			int bitSize = key.GetParameters().P.BitLength();
			if (forEncryption) {
				return (bitSize + 7) / 8 - 1;
			}
			else {
				return (bitSize + 7) / 8;
			}
		}
	}

	/// <summary>
	/// Return the maximum size for an output block to this engine. For Cramer
	/// Shoup this is always one byte less than the key size on decryption, and
	/// the same length as the key size on encryption.
	/// TODO: correct?
	/// </summary>
	/// <value>maximum size for an output block.</value>
	public virtual int OutputBlockSize {
		get {
			int bitSize = key.GetParameters().P.BitLength();
			if (forEncryption) {
				return (bitSize + 7) / 8;
			}
			else {
				return (bitSize + 7) / 8 - 1;
			}
		}
	}

	public virtual BigInteger ConvertInput(byte[] @in, int inOff, int inLen) {
		if (inLen > (InputBlockSize + 1)) {
			throw new DataLengthException("input too large for Cramer Shoup cipher.");
		}
		else if (inLen == (InputBlockSize + 1) && forEncryption) {
			throw new DataLengthException("input too large for Cramer Shoup cipher.");
		}
		byte[] block;
		if (inOff != 0 || inLen != @in.Length) {
			block = new byte[inLen];
			JavaSystem.Arraycopy(@in, inOff, block, 0, inLen);
		}
		else {
			block = @in;
		}
		BigInteger res = new BigInteger(1, block);
		if (res.CompareTo(key.GetParameters().P) >= 0) {
			throw new DataLengthException("input too large for Cramer Shoup cipher.");
		}
		return res;
	}

	public virtual byte[] ConvertOutput(BigInteger result) {
		byte[] output = result.ToByteArray();
		if (!forEncryption) {
			if (output[0] == 0 && output.Length > OutputBlockSize) {
				// have ended up with an extra zero byte, copy down.
				byte[] tmp = new byte[output.Length - 1];
				JavaSystem.Arraycopy(output, 1, tmp, 0, tmp.Length);
				return tmp;
			}
			if (output.Length < OutputBlockSize) {
				// have ended up with less bytes than normal, lengthen
				byte[] tmp = new byte[OutputBlockSize];
				JavaSystem.Arraycopy(output, 0, tmp, tmp.Length - output.Length, output.Length);
				return tmp;
			}
		}
		else {
			if (output[0] == 0) {
				// have ended up with an extra zero byte, copy down.
				byte[] tmp = new byte[output.Length - 1];
				JavaSystem.Arraycopy(output, 1, tmp, 0, tmp.Length);
				return tmp;
			}
		}
		return output;
	}

	public virtual CramerShoupCiphertext EncryptBlock(BigInteger input) {
		CramerShoupCiphertext result = null;
		if (!key.IsPrivate && this.forEncryption && key is CramerShoupPublicKeyParameters) {
			CramerShoupPublicKeyParameters pk = (CramerShoupPublicKeyParameters)key;
			BigInteger p = pk.GetParameters().P;
			BigInteger g1 = pk.GetParameters().G1;
			BigInteger g2 = pk.GetParameters().G2;
			BigInteger h = pk.H;
			if (!IsValidMessage(input, p)) {
				return result;
			}
			BigInteger r = GenerateRandomElement(p, random);
			BigInteger u1;
			BigInteger u2;
			BigInteger v;
			BigInteger e;
			BigInteger a;
			u1 = g1.ModPow(r, p);
			u2 = g2.ModPow(r, p);
			e = h.ModPow(r, p).Multiply(input).Mod(p);
			IDigest digest = pk.GetParameters().GetH();
			byte[] u1Bytes = u1.ToByteArray();
			digest.BlockUpdate(u1Bytes, 0, u1Bytes.Length);
			byte[] u2Bytes = u2.ToByteArray();
			digest.BlockUpdate(u2Bytes, 0, u2Bytes.Length);
			byte[] eBytes = e.ToByteArray();
			digest.BlockUpdate(eBytes, 0, eBytes.Length);
			if (this.label != null) {
				byte[] lBytes = this.label;
				digest.BlockUpdate(lBytes, 0, lBytes.Length);
			}
			byte[] @out = new byte[digest.GetDigestSize()];
			digest.DoFinal(@out, 0);
			a = new BigInteger(1, @out);
			v = pk.C.ModPow(r, p).Multiply(pk.D.ModPow(r.Multiply(a), p)).Mod(p);
			result = new CramerShoupCiphertext(u1, u2, e, v);
		}
		return result;
	}

	public virtual BigInteger DecryptBlock(CramerShoupCiphertext input) {
		BigInteger result = null;
		if (key.IsPrivate && !this.forEncryption && key is CramerShoupPrivateKeyParameters) {
			CramerShoupPrivateKeyParameters sk = (CramerShoupPrivateKeyParameters)key;
			BigInteger p = sk.GetParameters().P;
			IDigest digest = sk.GetParameters().GetH();
			byte[] u1Bytes = input.U1.ToByteArray();
			digest.BlockUpdate(u1Bytes, 0, u1Bytes.Length);
			byte[] u2Bytes = input.U2.ToByteArray();
			digest.BlockUpdate(u2Bytes, 0, u2Bytes.Length);
			byte[] eBytes = input.E.ToByteArray();
			digest.BlockUpdate(eBytes, 0, eBytes.Length);
			if (this.label != null) {
				byte[] lBytes = this.label;
				digest.BlockUpdate(lBytes, 0, lBytes.Length);
			}
			byte[] @out = new byte[digest.GetDigestSize()];
			digest.DoFinal(@out, 0);
			BigInteger a = new BigInteger(1, @out);
			BigInteger pSub1 = p.Subtract(ONE);
			// u1 and u2 are ciphertext components raised below to exponents carrying the private key,
			// so they have to be valid public values in [2, p-2]. Without this an all-zero ciphertext
			// with v = 0 satisfies the check below - 0 to any power is 0 - and then reaches the
			// exponentiations; the inverse of 0 does not exist, so the old code raised an unchecked
			// ArithmeticException out of a method declaring only CramerShoupCiphertextException.
			if (input.u1.CompareTo(ONE) <= 0 || input.u1.CompareTo(pSub1) >= 0 || input.u2.CompareTo(ONE) <= 0 || input.u2.CompareTo(pSub1) >= 0) {
				throw new CramerShoupCoreEngine.CramerShoupCiphertextException("Sorry, that ciphertext is not correct");
			}
			// Every exponent below carries long-term private key material and every base is a
			// caller-supplied ciphertext component, so each exponent is blinded with a random multiple
			// of p-1 before the variable-time modPow sees it. Raising a value coprime to a prime p to
			// p-1 gives 1, so the results are unchanged. The multiple is of p-1 and not of a subgroup
			// order: these parameters carry no q, and u1/u2 have only been range checked.
			BigInteger v = input.u1.ModPow(BigIntegers.CreateBlindedExponent(sk.X1.Add(sk.Y1.Multiply(a)), pSub1, random), p).Multiply(input.u2.ModPow(BigIntegers.CreateBlindedExponent(sk.X2.Add(sk.Y2.Multiply(a)), pSub1, random), p)).Mod(p);
			// check correctness of ciphertext
			if (input.v.Equals(v)) {
				// u1^-z as u1^(p-1-z), so that recovering the message needs no modInverse - which is
				// not constant time either, and was being applied to a secret-derived value.
				BigInteger negZ = BigIntegers.CreateBlindedExponent(pSub1.Subtract(sk.Z), pSub1, random);
				result = input.e.Multiply(input.u1.ModPow(negZ, p)).Mod(p);
			}
			else {
				throw new CramerShoupCoreEngine.CramerShoupCiphertextException("Sorry, that ciphertext is not correct");
			}
		}
		return result;
	}

	private BigInteger GenerateRandomElement(BigInteger p, SecureRandom random) {
		return BigIntegers.CreateRandomInRange(ONE, p.Subtract(ONE), random);
	}

	/// <summary>just checking whether the message m is actually less than the group order p</summary>
	private bool IsValidMessage(BigInteger m, BigInteger p) {
		return m.CompareTo(p) < 0;
	}

	protected virtual SecureRandom InitSecureRandom(bool needed, SecureRandom provided) {
		return needed ? CryptoServicesRegistrar.GetSecureRandom(provided) : null;
	}

	/// <summary>CS exception for wrong cipher-texts</summary>
	public partial class CramerShoupCiphertextException : System.Exception {
		public CramerShoupCiphertextException(string msg) : base(msg) {
		}
	}
}
