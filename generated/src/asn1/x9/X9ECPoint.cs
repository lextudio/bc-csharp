namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>Class for describing an ECPoint as a DER object.</summary>
public partial class X9ECPoint : Asn1Encodable {
	private readonly Asn1OctetString encoding;

	private ECCurve c;

	private ECPoint p;

	public X9ECPoint(ECPoint p, bool compressed) {
		this.p = p.Normalize();
		this.encoding = new DerOctetString(p.GetEncoded(compressed));
	}

	public X9ECPoint(ECCurve c, byte[] encoding) {
		this.c = c;
		this.encoding = new DerOctetString(Arrays.Clone(encoding));
	}

	public X9ECPoint(ECCurve c, Asn1OctetString s) : this(c, s.GetOctets()) {
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString PointEncoding {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(Arrays.Clone(encoding.GetOctets()));
		}
	}

	public virtual ECPoint Point {
		get {
			lock (this) {
				if (p == null) {
					p = c.DecodePoint(encoding.GetOctets()).Normalize();
				}
				return p;
			}
		}
	}

	public virtual bool IsPointCompressed {
		get {
			byte[] octets = encoding.GetOctets();
			return octets != null && octets.Length > 0 && (octets[0] == 2 || octets[0] == 3);
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///  ECPoint ::= OCTET STRING
	/// </code>
	/// <para>
	/// Octet string produced using ECPoint.getEncoded().</para>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return encoding;
	}
}
