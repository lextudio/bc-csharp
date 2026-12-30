namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Class representing the Definite-Length-type External
 */
public partial class DLExternal : DerExternal {
	internal override Asn1Object ToDERObject() => MakeDer();

	public static DLExternal FromSequence(Asn1Sequence seq) {
		return new DLExternal(seq);
	}

	public static DLExternal FromVector(Asn1EncodableVector vector) {
		return FromSequence(DLFactory.CreateSequence(vector));
	}

	/*
	 * Construct a Definite-Length EXTERNAL object, the input encoding vector must have exactly two elements on it.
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
	public DLExternal(Asn1EncodableVector vector) : this((Asn1Sequence)DLFactory.CreateSequence(vector)) {
	}

	/*
	 * Construct a Definite-Length EXTERNAL object, the input sequence must have exactly two elements on it.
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
	public DLExternal(DLSequence sequence) : base(sequence) {
	}

	/*
	 * Construct a Definite-Length EXTERNAL object, the input sequence must have exactly two elements on it.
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
	private DLExternal(Asn1Sequence sequence) : base(sequence) {
	}

	/*
	 * Creates a new instance of DERExternal
	 * See X.690 for more informations about the meaning of these parameters
	 * @param directReference The direct reference or <code>null</code> if not set.
	 * @param indirectReference The indirect reference or <code>null</code> if not set.
	 * @param dataValueDescriptor The data value descriptor or <code>null</code> if not set.
	 * @param externalData The external data in its encoded form.
	 */
	public DLExternal(DerObjectIdentifier directReference, DerInteger indirectReference, Asn1Object dataValueDescriptor, DerTaggedObject externalData) : base(directReference, indirectReference, dataValueDescriptor, externalData) {
	}

	/*
	 * Creates a new instance of Definite-Length External.
	 * See X.690 for more informations about the meaning of these parameters
	 * @param directReference The direct reference or <code>null</code> if not set.
	 * @param indirectReference The indirect reference or <code>null</code> if not set.
	 * @param dataValueDescriptor The data value descriptor or <code>null</code> if not set.
	 * @param encoding The encoding to be used for the external data
	 * @param externalData The external data
	 */
	public DLExternal(DerObjectIdentifier directReference, DerInteger indirectReference, Asn1Object dataValueDescriptor, int encoding, Asn1Object externalData) : base(directReference, indirectReference, dataValueDescriptor, encoding, externalData) {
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
			v.Add(dataValueDescriptor.ToDLObject());
		}
		v.Add(new DLTaggedObject(0 == encoding, encoding, externalContent));
		return new DLSequence(v);
	}

	internal override Asn1Object ToDLObject() {
		return this;
	}
}
