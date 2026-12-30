namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Class representing the DER-type External
 */
public partial class DerExternal : Asn1External {
	public static DerExternal FromSequence(Asn1Sequence seq) {
		return new DerExternal(seq);
	}

	public static DerExternal FromVector(Asn1EncodableVector vector) {
		return FromSequence(DerFactory.CreateSequence(vector));
	}

	/*
	 * Construct a DER EXTERNAL object, the input encoding vector must have exactly two elements on it.
	 * <p>
	 * Acceptable input formats are:
	 * <ul>
	 * <li> {@link ASN1ObjectIdentifier} + data {@link DERTaggedObject} (direct reference form)</li>
	 * <li> {@link ASN1Integer} + data {@link DERTaggedObject} (indirect reference form)</li>
	 * <li> Anything but {@link DERTaggedObject} + data {@link DERTaggedObject} (data value form)</li>
	 * </ul>
	 *
	 * @throws IllegalArgumentException if input size is wrong, or input is not an acceptable format
	 *
	 * @deprecated Use {@link #fromVector(ASN1EncodableVector)} instead.
	 */
	public DerExternal(Asn1EncodableVector vector) : this((Asn1Sequence)DerFactory.CreateSequence(vector)) {
	}

	/*
	 * Construct a DER EXTERNAL object, the input sequence must have exactly two elements on it.
	 * <p>
	 * Acceptable input formats are:
	 * <ul>
	 * <li> {@link ASN1ObjectIdentifier} + data {@link DERTaggedObject} (direct reference form)</li>
	 * <li> {@link ASN1Integer} + data {@link DERTaggedObject} (indirect reference form)</li>
	 * <li> Anything but {@link DERTaggedObject} + data {@link DERTaggedObject} (data value form)</li>
	 * </ul>
	 *
	 * @throws IllegalArgumentException if input size is wrong, or input is not an acceptable format
	 *
	 * @deprecated Use {@link #fromSequence(ASN1Sequence)} instead.
	 */
	public DerExternal(DerSequence sequence) : base(sequence) {
	}

	/*
	 * Construct a DER EXTERNAL object, the input sequence must have exactly two elements on it.
	 * <p>
	 * Acceptable input formats are:
	 * <ul>
	 * <li> {@link ASN1ObjectIdentifier} + data {@link DERTaggedObject} (direct reference form)</li>
	 * <li> {@link ASN1Integer} + data {@link DERTaggedObject} (indirect reference form)</li>
	 * <li> Anything but {@link DERTaggedObject} + data {@link DERTaggedObject} (data value form)</li>
	 * </ul>
	 *
	 * @throws IllegalArgumentException if input size is wrong, or input is not an acceptable format
	 */
	public DerExternal(Asn1Sequence sequence) : base(sequence) {
	}

	/*
	 * Creates a new instance of DERExternal
	 * See X.690 for more informations about the meaning of these parameters
	 * @param directReference The direct reference or <code>null</code> if not set.
	 * @param indirectReference The indirect reference or <code>null</code> if not set.
	 * @param dataValueDescriptor The data value descriptor or <code>null</code> if not set.
	 * @param externalData The external data in its encoded form.
	 */
	public DerExternal(DerObjectIdentifier directReference, DerInteger indirectReference, Asn1Object dataValueDescriptor, DerTaggedObject externalData) : base(directReference, indirectReference, dataValueDescriptor, externalData) {
	}

	/*
	 * Creates a new instance of DERExternal.
	 * See X.690 for more informations about the meaning of these parameters
	 * @param directReference The direct reference or <code>null</code> if not set.
	 * @param indirectReference The indirect reference or <code>null</code> if not set.
	 * @param dataValueDescriptor The data value descriptor or <code>null</code> if not set.
	 * @param encoding The encoding to be used for the external data
	 * @param externalData The external data
	 */
	public DerExternal(DerObjectIdentifier directReference, DerInteger indirectReference, Asn1Object dataValueDescriptor, int encoding, Asn1Object externalData) : base(directReference, indirectReference, dataValueDescriptor, encoding, externalData) {
	}

	internal override Asn1Sequence BuildSequence() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		if (directReference != null) {
			v.Add(directReference);
		}
		if (indirectReference != null) {
			v.Add(indirectReference);
		}
		if (dataValueDescriptor != null) {
			v.Add(dataValueDescriptor.ToDERObject());
		}
		v.Add(new DerTaggedObject(0 == encoding, encoding, externalContent));
		return new DerSequence(v);
	}

	internal override Asn1Object ToDERObject() {
		return this;
	}

	internal override Asn1Object ToDLObject() {
		return this;
	}
}
