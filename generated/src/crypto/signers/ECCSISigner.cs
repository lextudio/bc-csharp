namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using EccsiPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.EccsiPrivateKeyParameters;
using EccsiPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.EccsiPublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/// <summary>
/// Implementation of Elliptic Curve-based Certificateless Signatures for Identity-Based Encryption (ECCSI)
/// as defined in RFC 6507.
/// </summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc6507"/>
public partial class EccsiSigner : ISigner {
	private readonly BigInteger q;

	private readonly ECPoint G;

	private readonly IDigest digest;

	private BigInteger j;

	private BigInteger r;

	private ECPoint Y;

	private readonly ECPoint kpak;

	private readonly byte[] id;

	private ICipherParameters param;

	private ByteArrayOutputStream stream;

	private bool forSigning;

	private bool stale;

	private readonly int N;

	/// <summary>Constructs an ECCSI signer/verifier with KMS Public Authentication Key and user identity.</summary>
	/// <param name="kpak">KMS Public Authentication Key (KPAK) from RFC 6507 Section 2</param>
	/// <param name="id">User identity byte array formatted</param>
	public EccsiSigner(ECPoint kpak, X9ECParameters @params, IDigest digest, byte[] id) {
		this.kpak = kpak;
		this.id = id;
		this.q = @params.Curve.Order;
		this.G = @params.G;
		this.digest = digest;
		this.digest.Reset();
		// RFC 6507 sec. 2 sizes N by the prime p the curve is over, and r is an N-octet field
		// element; the order can be the wider of the two on a curve like secp160r1, and s' is
		// N octets as well, so take whichever is larger. On the RFC's own P-256 parameters,
		// and on every curve whose field and order share a bit length, the two agree.
		this.N = (JavaMath.Max(@params.Curve.FieldSize, q.BitLength()) + 7) >> 3;
	}

	/// <summary>Initializes the signer for either signature generation or verification.</summary>
	/// <param name="forSigning">true for signing, false for verification</param>
	/// <param name="param">
	/// Key parameters:
	///                   - For signing: <c>ParametersWithRandom</c> containing <c>ECCSIPrivateKeyParameters</c>,
	///                     or bare <c>ECCSIPrivateKeyParameters</c> to draw from the default SecureRandom
	///                   - For verification: <c>ECCSIPublicKeyParameters</c>
	/// </param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if invalid parameters are provided</remarks>
	public virtual void Init(bool forSigning, ICipherParameters param) {
		this.forSigning = forSigning;
		this.param = param;
		Reset();
	}

	public virtual void Update(byte b) {
		if (forSigning) {
			if (stale) {
				Reset();
			}
			digest.Update(b);
		}
		else {
			stream.Write((sbyte)b);
		}
	}

	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		if (forSigning) {
			if (stale) {
				Reset();
			}
			digest.BlockUpdate(@in, off, len);
		}
		else {
			stream.Write(@in, off, len);
		}
	}

	/// <summary>Generates an ECCSI signature according to RFC 6507 Section 5.2.1.</summary>
	/// <returns>
	/// Signature structure containing:
	///         - r (N bytes)
	///         - s (N bytes)
	///         - PVT (Public Validation Token)
	/// </returns>
	/// <exception cref="CryptoException">if cryptographic operations fail</exception>
	/// <exception cref="DataLengthException">if input data is invalid</exception>
	/// <remarks>Throws <c>IllegalArgumentException</c> if invalid SSK or j parameter is detected</remarks>
	public virtual byte[] GenerateSignature() {
		if (stale) {
			// a signature has already been formed with the current j and r; RFC 6507 sec. 5.2.1
			// draws them per signature, and a second signature over the same pair determines the
			// SSK, so set up afresh rather than reuse them
			Reset();
		}
		byte[] heBytes = new byte[digest.GetDigestSize()];
		digest.DoFinal(heBytes, 0);
		// whatever happens below, j and r are spent: the next message (or the retry after the
		// zero-denominator throw) must start from a fresh pair
		stale = true;
		//Compute s' = ( (( HE + r * SSK )^-1) * j ) modulo q
		ICipherParameters keyParam = param;
		if (keyParam is ParametersWithRandom) {
			keyParam = ((ParametersWithRandom)keyParam).Parameters;
		}
		EccsiPrivateKeyParameters @params = (EccsiPrivateKeyParameters)keyParam;
		BigInteger ssk = @params.SSK;
		// HE is a hash over public values and r is the unreduced Jx carried in the signature, so
		// reducing either with BigInteger reveals nothing; reset() has pinned ssk and j to
		// [1, q-1]. Every remaining step is then constant time: modMult for the products, modAdd
		// for the sum, and modOddInverse rather than the variable-time BigInteger.modInverse.
		// q is the curve order, hence odd.
		//
		// The products matter as much as the inverse here. HE and r are both public and change per
		// signature while ssk is the long-term secret, so a reduction of HE + r*ssk costing an
		// amount that depended on the quotient would answer a question about ssk once per
		// signature, and those answers combine.
		BigInteger he = (new BigInteger(1, heBytes)).Mod(q);
		BigInteger denominator = BigIntegers.ModAdd(q, he, BigIntegers.ModMult(q, r.Mod(q), ssk));
		if (denominator.Equals(BigIntegers.Zero)) {
			throw new System.ArgumentException("Invalid j, retry");
		}
		// both forms of the inverse throw ArithmeticException for a non-invertible value, which the
		// zero check above has already ruled out for a prime q
		BigInteger sPrime = BigIntegers.ModMult(q, BigIntegers.ModOddInverse(q, denominator), j);
		return Arrays.Concatenate(BigIntegers.AsUnsignedByteArray(this.N, r), BigIntegers.AsUnsignedByteArray(this.N, sPrime), @params.GetPublicKeyParameters().PVT.GetEncoded(false));
	}

	/// <summary>Verifies an ECCSI signature according to RFC 6507 Section 5.2.2.</summary>
	/// <param name="signature">Signature to verify (r || s || PVT)</param>
	/// <returns>true if signature is valid, false otherwise</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if signature format is invalid</remarks>
	public virtual bool VerifySignature(byte[] signature) {
		byte[] bytes = Arrays.CopyOf(signature, this.N);
		BigInteger s = new BigInteger(1, Arrays.CopyOfRange(signature, this.N, this.N << 1));
		r = (new BigInteger(1, bytes)).Mod(q);
		digest.BlockUpdate(bytes, 0, this.N);
		bytes = stream.ToByteArray();
		digest.BlockUpdate(bytes, 0, bytes.Length);
		bytes = new byte[digest.GetDigestSize()];
		digest.DoFinal(bytes, 0);
		BigInteger HE = (new BigInteger(1, bytes)).Mod(q);
		// Compute J = s*(HE*G + r*Y)
		ECPoint HE_G = G.Multiply(HE).Normalize();
		ECPoint rY = Y.Multiply(r).Normalize();
		ECPoint sum = HE_G.Add(rY).Normalize();
		ECPoint J = sum.Multiply(s).Normalize();
		BigInteger rComputed = J.AffineXCoord.ToBigInteger();
		return rComputed.Mod(q).Equals(r.Mod(q));
	}

	/// <summary>
	/// Resets the signer/verifier state and performs initial computations:
	/// - For signing: Validates KPAK consistency (RFC 6507 Section 5.1.2)
	/// - For verification: Computes Y = HS·PVT + KPAK
	///
	/// Also computes HS = hash(G || KPAK || ID || PVT) as per RFC 6507 Section 5.1.1
	/// </summary>
	public virtual void Reset() {
		digest.Reset();
		ICipherParameters param = this.param;
		SecureRandom random = null;
		if (param is ParametersWithRandom) {
			random = ((ParametersWithRandom)param).Random;
			param = ((ParametersWithRandom)param).Parameters;
		}
		ECPoint kpak_computed = null;
		ECPoint pvt;
		if (forSigning) {
			EccsiPrivateKeyParameters parameters = (EccsiPrivateKeyParameters)param;
			pvt = parameters.GetPublicKeyParameters().PVT;
			if (parameters.SSK.Signum() <= 0 || parameters.SSK.CompareTo(q) >= 0) {
				// RFC 6507 sec. 5.1.2 derives the SSK modulo q, so a value outside [1, q-1] is a
				// malformed key. Checked here because generateSignature multiplies it in a form
				// that requires it reduced, and because a wrong answer later is worse than this.
				// The key parameters cannot check it for themselves: unlike SAKKE's fixed RFC 6509
				// group, ECCSI keys do not carry their curve, so q is first known here.
				throw new System.ArgumentException("SSK must be in [1, q-1]");
			}
			if (random == null) {
				random = CryptoServicesRegistrar.SecureRandom;
			}
			// RFC 6507 sec. 5.2.1 asks for a random non-zero element of F_q, but a draw over q's
			// bit length can land on zero or above q; reject those. An in-range draw consumes the
			// same bytes it always did, and being reduced is what lets s' below be computed
			// without a variable-time reduction of a value derived from j.
			do {
				j = BigIntegers.CreateRandomBigInteger(q.BitLength(), random);
			} while (j.Signum() == 0 || j.CompareTo(q) >= 0);
			// j is the per-signature nonce and SSK the long-term secret signing key:
			// constant-time, not the curve's default wNAF multiplier
			ECPoint J = ECAlgorithms.MultiplySecret(G, j, q).Normalize();
			// RFC 6507 sec. 5.2.1 assigns r the N-octet Jx itself, not Jx mod q: sec. 5.2.2 has
			// the verifier check Jx = r modulo p, so a reduced r would fail a conforming external
			// verifier whenever Jx lands in [q, p)
			r = J.AffineXCoord.ToBigInteger();
			kpak_computed = ECAlgorithms.MultiplySecret(G, parameters.SSK, q);
		}
		else {
			EccsiPublicKeyParameters parameters = (EccsiPublicKeyParameters)param;
			pvt = parameters.PVT;
			stream = new ByteArrayOutputStream();
		}
		// compute HS
		byte[] tmp = G.GetEncoded(false);
		digest.BlockUpdate(tmp, 0, tmp.Length);
		tmp = kpak.GetEncoded(false);
		digest.BlockUpdate(tmp, 0, tmp.Length);
		digest.BlockUpdate(id, 0, id.Length);
		tmp = pvt.GetEncoded(false);
		digest.BlockUpdate(tmp, 0, tmp.Length);
		tmp = new byte[digest.GetDigestSize()];
		digest.DoFinal(tmp, 0);
		BigInteger HS = (new BigInteger(1, tmp)).Mod(q);
		//HE = hash( HS || r || M );
		digest.BlockUpdate(tmp, 0, tmp.Length);
		if (forSigning) {
			kpak_computed = kpak_computed.Subtract(pvt.Multiply(HS)).Normalize();
			if (!kpak_computed.Equals(kpak)) {
				throw new System.ArgumentException("Invalid KPAK");
			}
			byte[] rBytes = BigIntegers.AsUnsignedByteArray(this.N, r);
			digest.BlockUpdate(rBytes, 0, rBytes.Length);
		}
		else {
			// Compute Y = HS*PVT + KPAK
			Y = pvt.Multiply(HS).Add(kpak).Normalize();
		}
		stale = false;
	}
}
