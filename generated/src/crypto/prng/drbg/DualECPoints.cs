namespace Org.BouncyCastle.Crypto.Prng.Drbg;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * General class for providing point pairs for use with DualEC DRBG. See NIST SP 800-90A for further details.
 *
 * @deprecated Dual_EC_DRBG was withdrawn from SP 800-90A in Revision 1 (2015); see {@link DualECSP800DRBG}.
 */
public partial class DualECPoints {
	private readonly ECPoint p;

	private readonly ECPoint q;

	private readonly int securityStrength;

	private readonly int cofactor;

	/*
	 * Base Constructor.
	 * <p>
	 * The cofactor is used to calculate the output block length (maxOutlen) according to
	 * <pre>
	 *     max_outlen = largest multiple of 8 less than ((field size in bits) - (13 + log2(cofactor))
	 * </pre>
	 *
	 * @param securityStrength maximum security strength to be associated with these parameters
	 * @param p the P point.
	 * @param q the Q point.
	 * @param cofactor cofactor associated with the domain parameters for the point generation.
	 */
	public DualECPoints(int securityStrength, ECPoint p, ECPoint q, int cofactor) {
		if (!p.Curve.Equals(q.Curve)) {
			throw new System.ArgumentException("points need to be on the same curve");
		}
		this.securityStrength = securityStrength;
		this.p = p;
		this.q = q;
		this.cofactor = cofactor;
	}

	public virtual int GetSeedLen() {
		return p.Curve.FieldSize;
	}

	public virtual int GetMaxOutlen() {
		return ((p.Curve.FieldSize - (13 + Log2(cofactor))) / 8) * 8;
	}

	public virtual ECPoint GetP() {
		return p;
	}

	public virtual ECPoint GetQ() {
		return q;
	}

	public virtual int GetSecurityStrength() {
		return securityStrength;
	}

	public virtual int GetCofactor() {
		return cofactor;
	}

	private static int Log2(int value) {
		int log = 0;
		while ((value >>= 1) != 0) {
			log++;
		}
		return log;
	}
}
