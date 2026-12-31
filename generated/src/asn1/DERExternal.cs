namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Class representing the DER-type External</summary>
public partial class DerExternal : Asn1External {
	public static DerExternal FromSequence(Asn1Sequence seq) {
		return new DerExternal(seq);
	}

	public static DerExternal FromVector(Asn1EncodableVector vector) {
		return FromSequence(DerFactory.CreateSequence(vector));
	}

	/// <summary>
	/// Construct a DER EXTERNAL object, the input encoding vector must have exactly two elements on it.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Acceptable input formats are:
	/// </para><list type="bullet">
	/// <item><description> <see cref="DerObjectIdentifier"/> + data <see cref="DerTaggedObject"/> (direct reference form)</description></item>
	/// <item><description> <see cref="DerInteger"/> + data <see cref="DerTaggedObject"/> (indirect reference form)</description></item>
	/// <item><description> Anything but <see cref="DerTaggedObject"/> + data <see cref="DerTaggedObject"/> (data value form)</description></item>
	/// </list><para>Throws <c>IllegalArgumentException</c> if input size is wrong, or input is not an acceptable format</para><para>Deprecated. Use <see cref="DerExternal.FromVector"/> instead.</para>
	/// </remarks>
	public DerExternal(Asn1EncodableVector vector) : this((Asn1Sequence)DerFactory.CreateSequence(vector)) {
	}

	/// <summary>Construct a DER EXTERNAL object, the input sequence must have exactly two elements on it.</summary>
	/// <remarks>
	/// <para>
	/// Acceptable input formats are:
	/// </para><list type="bullet">
	/// <item><description> <see cref="DerObjectIdentifier"/> + data <see cref="DerTaggedObject"/> (direct reference form)</description></item>
	/// <item><description> <see cref="DerInteger"/> + data <see cref="DerTaggedObject"/> (indirect reference form)</description></item>
	/// <item><description> Anything but <see cref="DerTaggedObject"/> + data <see cref="DerTaggedObject"/> (data value form)</description></item>
	/// </list><para>Throws <c>IllegalArgumentException</c> if input size is wrong, or input is not an acceptable format</para><para>Deprecated. Use <see cref="DerExternal.FromSequence"/> instead.</para>
	/// </remarks>
	public DerExternal(DerSequence sequence) : base(sequence) {
	}

	/// <summary>Construct a DER EXTERNAL object, the input sequence must have exactly two elements on it.</summary>
	/// <remarks>
	/// <para>
	/// Acceptable input formats are:
	/// </para><list type="bullet">
	/// <item><description> <see cref="DerObjectIdentifier"/> + data <see cref="DerTaggedObject"/> (direct reference form)</description></item>
	/// <item><description> <see cref="DerInteger"/> + data <see cref="DerTaggedObject"/> (indirect reference form)</description></item>
	/// <item><description> Anything but <see cref="DerTaggedObject"/> + data <see cref="DerTaggedObject"/> (data value form)</description></item>
	/// </list><para>Throws <c>IllegalArgumentException</c> if input size is wrong, or input is not an acceptable format</para>
	/// </remarks>
	public DerExternal(Asn1Sequence sequence) : base(sequence) {
	}

	/// <summary>
	/// Creates a new instance of DERExternal
	/// See X.690 for more informations about the meaning of these parameters
	/// </summary>
	/// <param name="directReference">The direct reference or <c>null</c> if not set.</param>
	/// <param name="indirectReference">The indirect reference or <c>null</c> if not set.</param>
	/// <param name="dataValueDescriptor">The data value descriptor or <c>null</c> if not set.</param>
	/// <param name="externalData">The external data in its encoded form.</param>
	public DerExternal(DerObjectIdentifier directReference, DerInteger indirectReference, Asn1Object dataValueDescriptor, DerTaggedObject externalData) : base(directReference, indirectReference, dataValueDescriptor, externalData) {
	}

	/// <summary>
	/// Creates a new instance of DERExternal.
	/// See X.690 for more informations about the meaning of these parameters
	/// </summary>
	/// <param name="directReference">The direct reference or <c>null</c> if not set.</param>
	/// <param name="indirectReference">The indirect reference or <c>null</c> if not set.</param>
	/// <param name="dataValueDescriptor">The data value descriptor or <c>null</c> if not set.</param>
	/// <param name="encoding">The encoding to be used for the external data</param>
	/// <param name="externalData">The external data</param>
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
