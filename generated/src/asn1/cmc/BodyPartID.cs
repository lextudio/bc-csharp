namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

/// <summary>
/// <code>
///       bodyIdMax INTEGER ::= 4294967295
///
///       BodyPartID ::= INTEGER(0..bodyIdMax)
/// </code>
/// </summary>
public partial class BodyPartID : Asn1Encodable {
	public const long bodyIdMax = 4294967295L;

	private readonly long id;

	public BodyPartID(long id) {
		if (id < 0 || id > bodyIdMax) {
			throw new System.ArgumentException("id out of range");
		}
		this.id = id;
	}

	private BodyPartID(DerInteger id) : this(Convert(id.Value)) {
	}

	private static long Convert(BigInteger value) {
		if (value.BitLength() > 32) {
			throw new System.ArgumentException("id out of range");
		}
		return value.LongValue();
	}

	public static BodyPartID GetInstance(object o) {
		if (o is BodyPartID) {
			return (BodyPartID)o;
		}
		if (o != null) {
			return new BodyPartID(DerInteger.GetInstance(o));
		}
		return null;
	}

	public virtual long ID {
		get {
			return id;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return DerInteger.ValueOf(id);
	}
}
