namespace Org.BouncyCastle.Asn1.X500;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BCStyle = Org.BouncyCastle.Asn1.X500.Style.BCStyle;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>The X.500 Name object.</summary>
/// <remarks>
/// <code>
///     Name ::= CHOICE {
///                       RDNSequence }
///
///     RDNSequence ::= SEQUENCE OF RelativeDistinguishedName
///
///     RelativeDistinguishedName ::= SET SIZE (1..MAX) OF AttributeTypeAndValue
///
///     AttributeTypeAndValue ::= SEQUENCE {
///                                   type  OBJECT IDENTIFIER,
///                                   value ANY }
/// </code>
/// </remarks>
public partial class X500Name : Asn1Encodable, IAsn1Choice {
	private static IX500NameStyle defaultStyle = BCStyle.INSTANCE;

	private bool isHashCodeCalculated;

	private int hashCodeValue;

	private IX500NameStyle style;

	private Rdn[] rdns;

	private DerSequence rdnSeq;

	/// <remarks>Deprecated. use the getInstance() method that takes a style.</remarks>
	public X500Name(IX500NameStyle style, X500Name name) {
		this.style = style;
		this.rdns = name.rdns;
		this.rdnSeq = name.rdnSeq;
	}

	/// <summary>
	/// Constructor from ASN1Sequence
	///
	/// the principal will be a list of constructed sets, each containing an (OID, String) pair.
	/// </summary>
	private X500Name(Asn1Sequence seq) : this(defaultStyle, seq) {
	}

	private X500Name(IX500NameStyle style, Asn1Sequence seq) {
		int count = seq.Count;
		this.style = style;
		this.rdns = new Rdn[count];
		bool inPlace = true;
		for (int index = 0; index < count; ++index) {
			Asn1Encodable element = seq.GetObjectAt(index);
			Rdn rdn = Rdn.GetInstance(element);
			inPlace &= ((object)rdn == (object)element);
			rdns[index] = rdn;
		}
		if (inPlace) {
			this.rdnSeq = DerSequence.Convert(seq);
		}
		else {
			this.rdnSeq = new DerSequence(this.rdns);
		}
	}

	public X500Name(Rdn[] rDNs) : this(defaultStyle, rDNs) {
	}

	public X500Name(IX500NameStyle style, Rdn[] rDNs) {
		this.style = style;
		this.rdns = (Rdn[])((Rdn[])rDNs.Clone());
		this.rdnSeq = new DerSequence(this.rdns);
	}

	public X500Name(string dirName) : this(defaultStyle, dirName) {
	}

	public X500Name(IX500NameStyle style, string dirName) : this(style.FromString(dirName)) {
		this.style = style;
	}

	/// <summary>Return a X500Name based on the passed in tagged object.</summary>
	/// <param name="taggedObject">tag object holding name.</param>
	/// <param name="declaredExplicit">true if explicitly tagged false otherwise.</param>
	/// <returns>the X500Name</returns>
	public static X500Name GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		// TODO[api] Actually validate declaredExplicit is true (because this is a CHOICE)
		//        return getInstance(ASN1Util.getInstanceChoiceBaseObject(taggedObject, declaredExplicit, "X500Name"));
		return GetInstance(Asn1Sequence.GetInstance(taggedObject, true));
	}

	public static X500Name GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		// TODO[api] Actually validate declaredExplicit is true (because this is a CHOICE)
		//        return getInstance(ASN1Util.getTaggedChoiceBaseObject(taggedObject, declaredExplicit, "X500Name"));
		return GetInstance(Asn1Sequence.GetTagged(taggedObject, true));
	}

	public static X500Name GetInstance(object obj) {
		if (obj is X500Name) {
			return (X500Name)obj;
		}
		else if (obj != null) {
			return new X500Name(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static X500Name GetInstance(IX500NameStyle style, object obj) {
		if (obj is X500Name) {
			return new X500Name(style, (X500Name)obj);
		}
		else if (obj != null) {
			return new X500Name(style, Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>return an array of RDNs in structure order.</summary>
	/// <value>an array of RDN objects.</value>
	public virtual Rdn[] RDNs {
		get {
			return (Rdn[])((Rdn[])rdns.Clone());
		}
	}

	/// <summary>return an array of OIDs contained in the attribute type of each RDN in structure order.</summary>
	/// <value>an array, possibly zero length, of ASN1ObjectIdentifiers objects.</value>
	public virtual DerObjectIdentifier[] AttributeTypes {
		get {
			int count = rdns.Length;
			int totalSize = 0;
			for (int i = 0; i < count; ++i) {
				Rdn rdn = rdns[i];
				totalSize += rdn.Count;
			}
			DerObjectIdentifier[] oids = new DerObjectIdentifier[totalSize];
			int oidsOff = 0;
			for (int i = 0; i < count; ++i) {
				Rdn rdn = rdns[i];
				oidsOff += rdn.CollectAttributeTypes(oids, oidsOff);
			}
			return oids;
		}
	}

	/// <summary>return an array of RDNs containing the attribute type given by OID in structure order.</summary>
	/// <param name="attributeType">the type OID we are looking for.</param>
	/// <returns>an array, possibly zero length, of RDN objects.</returns>
	public virtual Rdn[] GetRDNs(DerObjectIdentifier attributeType) {
		Rdn[] res = new Rdn[rdns.Length];
		int count = 0;
		for (int i = 0; i != rdns.Length; i++) {
			Rdn rdn = rdns[i];
			if (rdn.ContainsAttributeType(attributeType)) {
				res[count++] = rdn;
			}
		}
		if (count < res.Length) {
			Rdn[] tmp = new Rdn[count];
			JavaSystem.Arraycopy(res, 0, tmp, 0, tmp.Length);
			res = tmp;
		}
		return res;
	}

	public virtual int Size() {
		return rdns.Length;
	}

	public override Asn1Object ToAsn1Object() {
		return rdnSeq;
	}

	public override int GetHashCode() {
		if (isHashCodeCalculated) {
			return hashCodeValue;
		}
		// set only once the value is in hand: marking it calculated first meant a style that threw
		// left every later call returning 0, turning one loud failure into a silent collision source
		hashCodeValue = style.CalculateHashCode(this);
		isHashCodeCalculated = true;
		return hashCodeValue;
	}

	/// <summary>test for equality - note: case is ignored.</summary>
	public override bool Equals(object obj) {
		if ((object)obj == (object)this) {
			return true;
		}
		if (!(obj is X500Name || obj is Asn1Sequence)) {
			return false;
		}
		Asn1Object derO = ((Asn1Encodable)obj).ToAsn1Object();
		if (ToAsn1Object().Equals(derO)) {
			return true;
		}
		try {
			return style.AreEqual(this, GetInstance(obj));
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			return false;
		}
	}

	public override string ToString() {
		return style.ToString(this);
	}

	/// <summary>Return the current default style.</summary>
	/// <value>default style for X500Name construction.</value>
	public static IX500NameStyle DefaultStyle {
		get {
			return defaultStyle;
		}
		set {
			if (value == null) {
				throw new System.ArgumentNullException(null, "cannot set style to null");
			}
			defaultStyle = value;
		}
	}
}
