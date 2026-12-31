namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Class representing the Definite-Length-type External</summary>
public partial class DLExternal : DerExternal {
	internal override Asn1Object ToDERObject() => MakeDer();

	public static DLExternal FromSequence(Asn1Sequence seq) {
		return new DLExternal(seq);
	}

	public static DLExternal FromVector(Asn1EncodableVector vector) {
		return FromSequence(DLFactory.CreateSequence(vector));
	}

	/// <summary>
	/// Construct a Definite-Length EXTERNAL object, the input encoding vector must have exactly two elements on it.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Acceptable input formats are:
	/// </para><list type="bullet">
	/// <item><description> <see cref="DerObjectIdentifier"/> + data <see cref="DerTaggedObject"/> (direct reference form)</description></item>
	/// <item><description> <see cref="DerInteger"/> + data <see cref="DerTaggedObject"/> (indirect reference form)</description></item>
	/// <item><description> Anything but <see cref="DerTaggedObject"/> + data <see cref="DerTaggedObject"/> (data value form)</description></item>
	/// </list><para>Throws <c>IllegalArgumentException</c> if input size is wrong, or input is not an acceptable format</para><para>Deprecated. Use <see cref="DLExternal.FromVector"/> instead.</para>
	/// </remarks>
	public DLExternal(Asn1EncodableVector vector) : this((Asn1Sequence)DLFactory.CreateSequence(vector)) {
	}

	/// <summary>
	/// Construct a Definite-Length EXTERNAL object, the input sequence must have exactly two elements on it.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Acceptable input formats are:
	/// </para><list type="bullet">
	/// <item><description> <see cref="DerObjectIdentifier"/> + data <see cref="DerTaggedObject"/> (direct reference form)</description></item>
	/// <item><description> <see cref="DerInteger"/> + data <see cref="DerTaggedObject"/> (indirect reference form)</description></item>
	/// <item><description> Anything but <see cref="DerTaggedObject"/> + data <see cref="DerTaggedObject"/> (data value form)</description></item>
	/// </list><para>Throws <c>IllegalArgumentException</c> if input size is wrong, or input is not an acceptable format</para><para>Deprecated. Use <see cref="DLExternal.FromSequence"/> instead.</para>
	/// </remarks>
	public DLExternal(DLSequence sequence) : base(sequence) {
	}

	/// <summary>
	/// Construct a Definite-Length EXTERNAL object, the input sequence must have exactly two elements on it.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Acceptable input formats are:
	/// </para><list type="bullet">
	/// <item><description> <see cref="DerObjectIdentifier"/> + data <see cref="DerTaggedObject"/> (direct reference form)</description></item>
	/// <item><description> <see cref="DerInteger"/> + data <see cref="DerTaggedObject"/> (indirect reference form)</description></item>
	/// <item><description> Anything but <see cref="DerTaggedObject"/> + data <see cref="DerTaggedObject"/> (data value form)</description></item>
	/// </list><para>Throws <c>IllegalArgumentException</c> if input size is wrong, or input is not an acceptable format</para>
	/// </remarks>
	private DLExternal(Asn1Sequence sequence) : base(sequence) {
	}

	/// <summary>
	/// Creates a new instance of DERExternal
	/// See X.690 for more informations about the meaning of these parameters
	/// </summary>
	/// <param name="directReference">The direct reference or <c>null</c> if not set.</param>
	/// <param name="indirectReference">The indirect reference or <c>null</c> if not set.</param>
	/// <param name="dataValueDescriptor">The data value descriptor or <c>null</c> if not set.</param>
	/// <param name="externalData">The external data in its encoded form.</param>
	public DLExternal(DerObjectIdentifier directReference, DerInteger indirectReference, Asn1Object dataValueDescriptor, DerTaggedObject externalData) : base(directReference, indirectReference, dataValueDescriptor, externalData) {
	}

	/// <summary>
	/// Creates a new instance of Definite-Length External.
	/// See X.690 for more informations about the meaning of these parameters
	/// </summary>
	/// <param name="directReference">The direct reference or <c>null</c> if not set.</param>
	/// <param name="indirectReference">The indirect reference or <c>null</c> if not set.</param>
	/// <param name="dataValueDescriptor">The data value descriptor or <c>null</c> if not set.</param>
	/// <param name="encoding">The encoding to be used for the external data</param>
	/// <param name="externalData">The external data</param>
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
