namespace Org.BouncyCastle.Asn1.UA;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;

/// <summary>
/// DSTU4145 encodes points somewhat differently than X9.62
/// It compresses the point to the size of the field element
/// </summary>
public abstract partial class Dstu4145PointEncoder {
	private static ECFieldElement Trace(ECFieldElement fe) {
		ECFieldElement t = fe;
		for (int i = 1; i < fe.FieldSize; ++i) {
			t = t.Square().Add(fe);
		}
		return t;
	}

	/// <summary>
	/// Solves a quadratic equation <c>z2 + z = beta</c>(X9.62
	/// D.1.6) The other solution is <c>z + 1</c>.
	/// </summary>
	/// <param name="beta">The value to solve the quadratic equation for.</param>
	/// <returns>
	/// the solution for <c>z2 + z = beta</c> or
	///         <c>null</c> if no solution exists.
	/// </returns>
	private static ECFieldElement SolveQuadraticEquation(ECCurve curve, ECFieldElement beta) {
		if (beta.IsZero) {
			return beta;
		}
		ECFieldElement zeroElement = curve.FromBigInteger(IECConstants.Zero);
		ECFieldElement z = null;
		ECFieldElement gamma = null;
		System.Random rand = new System.Random();
		int m = beta.FieldSize;
		do {
			ECFieldElement t = curve.FromBigInteger(new BigInteger(m, rand));
			z = zeroElement;
			ECFieldElement w = beta;
			for (int i = 1; i <= m - 1; i++) {
				ECFieldElement w2 = w.Square();
				z = z.Square().Add(w2.Multiply(t));
				w = w2.Add(beta);
			}
			if (!w.IsZero) {
				return null;
			}
			gamma = z.Square().Add(z);
		} while (gamma.IsZero);
		return z;
	}

	public static byte[] EncodePoint(ECPoint Q) {
		/*if (!Q.isCompressed())
		Q=new ECPoint.F2m(Q.getCurve(),Q.getX(),Q.getY(),true);

		byte[] bytes=Q.getEncoded();

		if (bytes[0]==0x02)
		bytes[bytes.length-1]&=0xFE;
		else if (bytes[0]==0x02)
		bytes[bytes.length-1]|=0x01;

		return Arrays.copyOfRange(bytes, 1, bytes.length);*/
		Q = Q.Normalize();
		ECFieldElement x = Q.AffineXCoord;
		byte[] bytes = x.Encoded;
		if (!x.IsZero) {
			ECFieldElement z = Q.AffineYCoord.Divide(x);
			if (Trace(z).IsOne) {
				bytes[bytes.Length - 1] = unchecked((byte)(bytes[bytes.Length - 1] | (0x01)));
			}
			else {
				bytes[bytes.Length - 1] = unchecked((byte)(bytes[bytes.Length - 1] & (0xFE)));
			}
		}
		return bytes;
	}

	public static ECPoint DecodePoint(ECCurve curve, byte[] bytes) {
		/*byte[] bp_enc=new byte[bytes.length+1];
		if (0==(bytes[bytes.length-1]&0x1))
		bp_enc[0]=0x02;
		else
		bp_enc[0]=0x03;
		System.arraycopy(bytes, 0, bp_enc, 1, bytes.length);
		if (!trace(curve.fromBigInteger(new BigInteger(1, bytes))).equals(curve.getA().toBigInteger()))
		bp_enc[bp_enc.length-1]^=0x01;

		return curve.decodePoint(bp_enc);*/
		ECFieldElement k = curve.FromBigInteger(BigInteger.ValueOf(bytes[bytes.Length - 1] & 0x1));
		ECFieldElement xp = curve.FromBigInteger(new BigInteger(1, bytes));
		if (!Trace(xp).Equals(curve.A)) {
			xp = xp.AddOne();
		}
		ECFieldElement yp = null;
		if (xp.IsZero) {
			yp = curve.B.Sqrt();
		}
		else {
			ECFieldElement beta = xp.Square().Invert().Multiply(curve.B).Add(curve.A).Add(xp);
			ECFieldElement z = SolveQuadraticEquation(curve, beta);
			if (z != null) {
				if (!Trace(z).Equals(k)) {
					z = z.AddOne();
				}
				yp = xp.Multiply(z);
			}
		}
		if (yp == null) {
			throw new System.ArgumentException("Invalid point compression");
		}
		return curve.ValidatePoint(xp.ToBigInteger(), yp.ToBigInteger());
	}
}
