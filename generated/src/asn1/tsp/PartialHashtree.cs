namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>Implementation of PartialHashtree, as defined in RFC 4998.</summary>
/// <remarks>
/// <para>
/// The ASN.1 notation for a PartialHashTree is:
/// </para><para>
/// PartialHashtree ::= SEQUENCE OF OCTET STRING</para>
/// </remarks>
public partial class PartialHashtree : Asn1Encodable {
	/// <summary>Hash values that constitute the hash tree, as ASN.1 Octet Strings.</summary>
	private readonly Asn1Sequence values;

	/// <summary>Return a PartialHashtree from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <returns>a PartialHashtree instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static PartialHashtree GetInstance(object obj) {
		if (obj is PartialHashtree) {
			return (PartialHashtree)obj;
		}
		else if (obj != null) {
			return new PartialHashtree(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private PartialHashtree(Asn1Sequence values) {
		for (int i = 0; i != values.Count; i++) {
			if (!(values.GetObjectAt(i) is Asn1OctetString)) {
				throw new System.ArgumentException("unknown object in constructor: " + values.GetObjectAt(i).GetType().GetName());
			}
		}
		this.values = values;
	}

	public PartialHashtree(byte[] values) : this(new byte[][] { values }) {
	}

	public PartialHashtree(byte[][] values) {
		Asn1EncodableVector v = new Asn1EncodableVector(values.Length);
		for (int i = 0; i != values.Length; i++) {
			v.Add(new DerOctetString(Arrays.Clone(values[i])));
		}
		this.values = new DerSequence(v);
	}

	public virtual int ValueCount {
		get {
			return values.Count;
		}
	}

	public virtual byte[][] Values {
		get {
			byte[][] rv = new byte[values.Count][];
			for (int i = 0; i != rv.Length; i++) {
				rv[i] = Arrays.Clone(Asn1OctetString.GetInstance(values.GetObjectAt(i)).Octets);
			}
			return rv;
		}
	}

	public virtual bool ContainsHash(byte[] hash) {
		Enumeration<object> hashes = values.Objects;
		while (hashes.HasMoreElements()) {
			byte[] currentHash = Asn1OctetString.GetInstance(hashes.NextElement()).Octets;
			if (Arrays.ConstantTimeAreEqual(hash, currentHash)) {
				return true;
			}
		}
		return false;
	}

	public override Asn1Object ToAsn1Object() {
		return values;
	}
}
