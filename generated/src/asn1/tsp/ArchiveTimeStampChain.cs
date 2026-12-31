namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>Implementation of ArchiveTimeStampChain type, as defined in RFC4998 and RFC6283.</summary>
/// <remarks>
/// <para>
/// An ArchiveTimeStampChain corresponds to a SEQUENCE OF ArchiveTimeStamps, and has the following
/// ASN.1 Syntax:
/// </para><para>
/// ArchiveTimeStampChain ::= SEQUENCE OF ArchiveTimeStamp</para>
/// </remarks>
public partial class ArchiveTimeStampChain : Asn1Encodable {
	private Asn1Sequence archiveTimeStamps;

	/// <summary>Return an ArchiveTimeStampChain from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <returns>an ArchiveTimeStampChain instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static ArchiveTimeStampChain GetInstance(object obj) {
		if (obj is ArchiveTimeStampChain) {
			return (ArchiveTimeStampChain)obj;
		}
		else if (obj != null) {
			return new ArchiveTimeStampChain(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public ArchiveTimeStampChain(ArchiveTimeStamp archiveTimeStamp) {
		this.archiveTimeStamps = new DerSequence(archiveTimeStamp);
	}

	public ArchiveTimeStampChain(ArchiveTimeStamp[] archiveTimeStamps) {
		this.archiveTimeStamps = new DerSequence(archiveTimeStamps);
	}

	private ArchiveTimeStampChain(Asn1Sequence sequence) {
		Asn1EncodableVector vector = new Asn1EncodableVector(sequence.Count);
		Enumeration<object> objects = sequence.Objects;
		while (objects.HasMoreElements()) {
			vector.Add(ArchiveTimeStamp.GetInstance(objects.NextElement()));
		}
		this.archiveTimeStamps = new DerSequence(vector);
	}

	public virtual ArchiveTimeStamp[] ArchiveTimestamps {
		get {
			ArchiveTimeStamp[] rv = new ArchiveTimeStamp[archiveTimeStamps.Count];
			for (int i = 0; i != rv.Length; i++) {
				rv[i] = ArchiveTimeStamp.GetInstance(archiveTimeStamps.GetObjectAt(i));
			}
			return rv;
		}
	}

	/// <summary>Adds an <see cref="ArchiveTimeStamp"/> object to the archive timestamp chain.</summary>
	/// <param name="archiveTimeStamp">the <see cref="ArchiveTimeStamp"/> to add.</param>
	/// <returns>returns the modified chain.</returns>
	public virtual ArchiveTimeStampChain Append(ArchiveTimeStamp archiveTimeStamp) {
		Asn1EncodableVector v = new Asn1EncodableVector(archiveTimeStamps.Count + 1);
		for (int i = 0; i != archiveTimeStamps.Count; i++) {
			v.Add(archiveTimeStamps.GetObjectAt(i));
		}
		v.Add(archiveTimeStamp);
		return new ArchiveTimeStampChain(new DerSequence(v));
	}

	public override Asn1Object ToAsn1Object() {
		return archiveTimeStamps;
	}
}
