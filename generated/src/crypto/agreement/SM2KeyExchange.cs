namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithID = Org.BouncyCastle.Crypto.Parameters.ParametersWithID;
using SM2KeyExchangePrivateParameters = Org.BouncyCastle.Crypto.Parameters.SM2KeyExchangePrivateParameters;
using SM2KeyExchangePublicParameters = Org.BouncyCastle.Crypto.Parameters.SM2KeyExchangePublicParameters;
using SM3Digest = Org.BouncyCastle.Crypto.Digests.SM3Digest;

/*
 * SM2 Key Exchange protocol - based on https://tools.ietf.org/html/draft-shen-sm2-ecdsa-02
 */
public partial class SM2KeyExchange {
	private readonly IDigest digest;

	private byte[] userID;

	private ECPrivateKeyParameters staticKey;

	private ECPoint staticPubPoint;

	private ECPoint ephemeralPubPoint;

	private ECDomainParameters ecParams;

	private int w;

	private ECPrivateKeyParameters ephemeralKey;

	private bool initiator;

	public SM2KeyExchange() : this(new SM3Digest()) {
	}

	public SM2KeyExchange(IDigest digest) {
		this.digest = digest;
	}

	public virtual void Init(ICipherParameters privParam) {
		SM2KeyExchangePrivateParameters baseParam;
		if (privParam is ParametersWithID) {
			baseParam = (SM2KeyExchangePrivateParameters)((ParametersWithID)privParam).Parameters;
			userID = CheckUserID(((ParametersWithID)privParam).GetID());
		}
		else {
			baseParam = (SM2KeyExchangePrivateParameters)privParam;
			userID = new byte[0];
		}
		initiator = baseParam.IsInitiator;
		staticKey = baseParam.StaticPrivateKey;
		ephemeralKey = baseParam.EphemeralPrivateKey;
		ecParams = staticKey.Parameters;
		staticPubPoint = baseParam.StaticPublicPoint;
		ephemeralPubPoint = baseParam.EphemeralPublicPoint;
		w = ecParams.Curve.FieldSize / 2 - 1;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("SM2KE", this.staticKey));
	}

	public virtual byte[] CalculateKey(int kLen, ICipherParameters pubParam) {
		SM2KeyExchangePublicParameters otherPub;
		byte[] otherUserID;
		if (pubParam is ParametersWithID) {
			otherPub = (SM2KeyExchangePublicParameters)((ParametersWithID)pubParam).Parameters;
			otherUserID = CheckUserID(((ParametersWithID)pubParam).GetID());
		}
		else {
			otherPub = (SM2KeyExchangePublicParameters)pubParam;
			otherUserID = new byte[0];
		}
		byte[] za = GetZ(digest, userID, staticPubPoint);
		byte[] zb = GetZ(digest, otherUserID, otherPub.StaticPublicKey.Q);
		ECPoint U = CalculateU(otherPub);
		byte[] rv;
		if (initiator) {
			rv = Kdf(U, za, zb, kLen);
		}
		else {
			rv = Kdf(U, zb, za, kLen);
		}
		return rv;
	}

	public virtual byte[][] CalculateKeyWithConfirmation(int kLen, byte[] confirmationTag, ICipherParameters pubParam) {
		SM2KeyExchangePublicParameters otherPub;
		byte[] otherUserID;
		if (pubParam is ParametersWithID) {
			otherPub = (SM2KeyExchangePublicParameters)((ParametersWithID)pubParam).Parameters;
			otherUserID = CheckUserID(((ParametersWithID)pubParam).GetID());
		}
		else {
			otherPub = (SM2KeyExchangePublicParameters)pubParam;
			otherUserID = new byte[0];
		}
		if (initiator && confirmationTag == null) {
			throw new System.ArgumentException("if initiating, confirmationTag must be set");
		}
		byte[] za = GetZ(digest, userID, staticPubPoint);
		byte[] zb = GetZ(digest, otherUserID, otherPub.StaticPublicKey.Q);
		ECPoint U = CalculateU(otherPub);
		byte[] rv;
		if (initiator) {
			rv = Kdf(U, za, zb, kLen);
			byte[] inner = CalculateInnerHash(digest, U, za, zb, ephemeralPubPoint, otherPub.EphemeralPublicKey.Q);
			byte[] s1 = S1(digest, U, inner);
			if (!Arrays.ConstantTimeAreEqual(s1, confirmationTag)) {
				throw new System.InvalidOperationException("confirmation tag mismatch");
			}
			return new byte[][] { rv, S2(digest, U, inner) };
		}
		else {
			rv = Kdf(U, zb, za, kLen);
			byte[] inner = CalculateInnerHash(digest, U, zb, za, otherPub.EphemeralPublicKey.Q, ephemeralPubPoint);
			return new byte[][] { rv, S1(digest, U, inner), S2(digest, U, inner) };
		}
	}

	private ECPoint CalculateU(SM2KeyExchangePublicParameters otherPub) {
		ECDomainParameters @params = staticKey.Parameters;
		ECPoint p1 = ECAlgorithms.CleanPoint(@params.Curve, otherPub.StaticPublicKey.Q);
		ECPoint p2 = ECAlgorithms.CleanPoint(@params.Curve, otherPub.EphemeralPublicKey.Q);
		BigInteger x1 = Reduce(ephemeralPubPoint.AffineXCoord.ToBigInteger());
		BigInteger x2 = Reduce(p2.AffineXCoord.ToBigInteger());
		BigInteger tA = staticKey.D.Add(x1.Multiply(ephemeralKey.D));
		BigInteger k1 = ecParams.H.Multiply(tA).Mod(ecParams.N);
		BigInteger k2 = k1.Multiply(x2).Mod(ecParams.N);
		/*
		 * Both scalars derive from tA, which derives from the private keys, so
		 * ECAlgorithms.sumOfTwoMultiplies (interleaved wNAF) cannot be used here - its timing
		 * depends on them. Two constant-time multiplications and an addition instead; that gives
		 * up Shamir's trick, so this is roughly twice the point arithmetic it was.
		 */
		return ECAlgorithms.SumOfTwoMultipliesSecret(p1, k1, p2, k2, ecParams.N).Normalize();
	}

	private byte[] Kdf(ECPoint u, byte[] za, byte[] zb, int klen) {
		int digestSize = digest.GetDigestSize();
		byte[] buf = new byte[JavaMath.Max(4, digestSize)];
		byte[] rv = new byte[(klen + 7) / 8];
		int off = 0;
		IMemoable memo = null;
		IMemoable copy = null;
		if (digest is IMemoable) {
			AddFieldElement(digest, u.AffineXCoord);
			AddFieldElement(digest, u.AffineYCoord);
			digest.BlockUpdate(za, 0, za.Length);
			digest.BlockUpdate(zb, 0, zb.Length);
			memo = (IMemoable)digest;
			copy = memo.Copy();
		}
		int ct = 0;
		while (off < rv.Length) {
			if (memo != null) {
				memo.Reset(copy);
			}
			else {
				AddFieldElement(digest, u.AffineXCoord);
				AddFieldElement(digest, u.AffineYCoord);
				digest.BlockUpdate(za, 0, za.Length);
				digest.BlockUpdate(zb, 0, zb.Length);
			}
			Pack.IntToBigEndian(++ct, buf, 0);
			digest.BlockUpdate(buf, 0, 4);
			digest.DoFinal(buf, 0);
			int copyLen = JavaMath.Min(digestSize, rv.Length - off);
			JavaSystem.Arraycopy(buf, 0, rv, off, copyLen);
			off += copyLen;
		}
		return rv;
	}

	//x1~=2^w+(x1 AND (2^w-1))
	private BigInteger Reduce(BigInteger x) {
		return x.And(BigInteger.ValueOf(1).ShiftLeft(w).Subtract(BigInteger.ValueOf(1))).SetBit(w);
	}

	private byte[] S1(IDigest digest, ECPoint u, byte[] inner) {
		digest.Update(unchecked((byte)(0x02)));
		AddFieldElement(digest, u.AffineYCoord);
		digest.BlockUpdate(inner, 0, inner.Length);
		return DigestDoFinal();
	}

	private byte[] CalculateInnerHash(IDigest digest, ECPoint u, byte[] za, byte[] zb, ECPoint p1, ECPoint p2) {
		AddFieldElement(digest, u.AffineXCoord);
		digest.BlockUpdate(za, 0, za.Length);
		digest.BlockUpdate(zb, 0, zb.Length);
		AddFieldElement(digest, p1.AffineXCoord);
		AddFieldElement(digest, p1.AffineYCoord);
		AddFieldElement(digest, p2.AffineXCoord);
		AddFieldElement(digest, p2.AffineYCoord);
		return DigestDoFinal();
	}

	private byte[] S2(IDigest digest, ECPoint u, byte[] inner) {
		digest.Update(unchecked((byte)(0x03)));
		AddFieldElement(digest, u.AffineYCoord);
		digest.BlockUpdate(inner, 0, inner.Length);
		return DigestDoFinal();
	}

	private byte[] GetZ(IDigest digest, byte[] userID, ECPoint pubPoint) {
		AddUserID(digest, userID);
		AddFieldElement(digest, ecParams.Curve.A);
		AddFieldElement(digest, ecParams.Curve.B);
		AddFieldElement(digest, ecParams.G.AffineXCoord);
		AddFieldElement(digest, ecParams.G.AffineYCoord);
		AddFieldElement(digest, pubPoint.AffineXCoord);
		AddFieldElement(digest, pubPoint.AffineYCoord);
		return DigestDoFinal();
	}

	private void AddUserID(IDigest digest, byte[] userID) {
		int len = userID.Length * 8;
		//        assert len >>> 16 == 0;
		digest.Update((byte)(len >>> 8));
		digest.Update((byte)len);
		digest.BlockUpdate(userID, 0, userID.Length);
	}

	private void AddFieldElement(IDigest digest, ECFieldElement v) {
		byte[] p = v.GetEncoded();
		digest.BlockUpdate(p, 0, p.Length);
	}

	private byte[] DigestDoFinal() {
		byte[] result = new byte[digest.GetDigestSize()];
		digest.DoFinal(result, 0);
		return result;
	}

	private static byte[] CheckUserID(byte[] userID) {
		// The length in bits must be expressible in two bytes
		if (userID.Length >= 8192) {
			throw new System.ArgumentException("SM2 user ID must be less than 2^16 bits long");
		}
		return userID;
	}
}
