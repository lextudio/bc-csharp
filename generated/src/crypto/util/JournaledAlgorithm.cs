namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/// <summary>
/// JournaledAlgorithm keeps state of the JournalingSecureRandom and the
/// AlgorithmIdentifier necessary to fully resume an encryption session. This
/// class can be used to retrieve a session even if a process is completely
/// stopped. NOTE: This should be used with a shutdown hook to save the state of
/// the journaling and the algorithm identifier even in the case of a forced
/// shutdown.
/// </summary>
/// <remarks>
/// <para>
/// The raw encoding is in ASN.1 format.
/// </para>
/// <para>
/// Details: Use serialization of critical parameters of the the
/// JournalingSecureRandom and AlgorithmIdentifier. Because these two classes are
/// not serializable, create interior class to serialize only the critical
/// parameters in the form of byte[] arrays</para>
/// </remarks>
public partial class JournaledAlgorithm : IEncodable {
	private JournalingSecureRandom journaling;

	private AlgorithmIdentifier algID;

	public JournaledAlgorithm(AlgorithmIdentifier aid, JournalingSecureRandom journaling) {
		if (aid == null) {
			throw new System.ArgumentNullException(null, "AlgorithmIdentifier passed to JournaledAlgorithm is null");
		}
		else if (journaling == null) {
			throw new System.ArgumentNullException(null, "JournalingSecureRandom passed to JournaledAlgorithm is null");
		}
		this.journaling = journaling;
		this.algID = aid;
	}

	/// <summary>
	/// Construct from a previous encoding, using CryptoServicesRegistrar.getSecureRandom() as the backup source of entropy.
	/// </summary>
	/// <param name="encoding">raw encoding of a previous JournaledAlgorithm.</param>
	public JournaledAlgorithm(byte[] encoding) : this(encoding, CryptoServicesRegistrar.SecureRandom) {
	}

	/// <summary>
	/// Construct from a previous encoding, using the passed in random as a source for when the existing entropy runs out.
	/// </summary>
	/// <param name="encoding">raw encoding of a previous JournaledAlgorithm.</param>
	/// <param name="random">back up source of entropy.</param>
	public JournaledAlgorithm(byte[] encoding, SecureRandom random) {
		if (encoding == null) {
			throw new System.ArgumentNullException(null, "encoding passed to JournaledAlgorithm is null");
		}
		else if (random == null) {
			throw new System.ArgumentNullException(null, "random passed to JournaledAlgorithm is null");
		}
		InitFromEncoding(encoding, random);
	}

	private void InitFromEncoding(byte[] encoding, SecureRandom random) {
		Asn1Sequence seq = Asn1Sequence.GetInstance(encoding);
		this.algID = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		this.journaling = new JournalingSecureRandom(Asn1OctetString.GetInstance(seq.GetObjectAt(1)).GetOctets(), random);
	}

	public virtual JournalingSecureRandom JournalingSecureRandom {
		get {
			return journaling;
		}
	}

	public virtual AlgorithmIdentifier AlgorithmIdentifier {
		get {
			return algID;
		}
	}

	/// <summary>
	/// Store state of JournalingSecureRandom and AlgorithmIdentifier in temporary
	/// file
	/// </summary>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void StoreState(File tempfile) {
		if (tempfile == null) {
			throw new System.ArgumentNullException(null, "file for storage is null in JournaledAlgorithm");
		}
		// Extract key information in byte[] form
		FileOutputStream fOut = new FileOutputStream(tempfile);
		try {
			StoreState(fOut);
		}
		finally {
			fOut.Close();
		}
	}

	public virtual void StoreState(OutputStream @out) {
		if (@out == null) {
			throw new System.ArgumentNullException(null, "output stream for storage is null in JournaledAlgorithm");
		}
		@out.Write(this.GetEncoded());
	}

	public static JournaledAlgorithm GetState(InputStream stateIn, SecureRandom random) {
		if (stateIn == null) {
			throw new System.ArgumentNullException(null, "stream for loading is null in JournaledAlgorithm");
		}
		InputStream fIn = new BufferedInputStream(stateIn);
		try {
			return new JournaledAlgorithm(Streams.ReadAll(fIn), random);
		}
		finally {
			fIn.Close();
		}
	}

	/// <summary>Reconstructs JournaledAlgorithm session from file containing it's raw encoding.</summary>
	/// <param name="tempfile">temporary file containing serialized state</param>
	/// <remarks><para>Throws <c>IOException</c> </para><para>Throws <c>ClassNotFoundException</c> </para></remarks>
	public static JournaledAlgorithm GetState(File tempfile, SecureRandom random) {
		if (tempfile == null) {
			throw new System.ArgumentNullException(null, "File for loading is null in JournaledAlgorithm");
		}
		InputStream fIn = new BufferedInputStream(new FileInputStream(tempfile));
		try {
			return new JournaledAlgorithm(Streams.ReadAll(fIn), random);
		}
		finally {
			fIn.Close();
		}
	}

	public virtual byte[] GetEncoded() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(algID);
		v.Add(new DerOctetString(journaling.FullTranscript));
		return (new DerSequence(v)).GetEncoded();
	}

	private void ReadObject(ObjectInputStream @in) {
		@in.DefaultReadObject();
		InitFromEncoding((byte[])@in.ReadObject(), CryptoServicesRegistrar.SecureRandom);
	}

	private void WriteObject(ObjectOutputStream @out) {
		@out.DefaultWriteObject();
		@out.WriteObject(GetEncoded());
	}
}
