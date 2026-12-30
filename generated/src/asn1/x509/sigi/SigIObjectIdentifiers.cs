namespace Org.BouncyCastle.Asn1.X509.SigI;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * Object Identifiers of SigI specifciation (German Signature Law
 * Interoperability specification).
 */
public partial interface SigIObjectIdentifiers {
	/*
	 * OID: 1.3.36.8
	 */
	public static readonly DerObjectIdentifier IdSigI = new DerObjectIdentifier("1.3.36.8");

	/*
	 * Key purpose IDs for German SigI (Signature Interoperability
	 * Specification)
	 * <p>
	 * OID: 1.3.36.8.2
	 */
	public static readonly DerObjectIdentifier IdSigIKP = new DerObjectIdentifier("1.3.36.8.2");

	/*
	 * Certificate policy IDs for German SigI (Signature Interoperability
	 * Specification)
	 * <p>
	 * OID: 1.3.36.8.1
	 */
	public static readonly DerObjectIdentifier IdSigICP = new DerObjectIdentifier("1.3.36.8.1");

	/*
	 * Other Name IDs for German SigI (Signature Interoperability Specification)
	 * <p>
	 * OID: 1.3.36.8.4
	 */
	public static readonly DerObjectIdentifier IdSigION = new DerObjectIdentifier("1.3.36.8.4");

	/*
	 * To be used for for the generation of directory service certificates.
	 * <p>
	 * OID: 1.3.36.8.2.1
	 */
	public static readonly DerObjectIdentifier IdSigIKPDirectoryService = new DerObjectIdentifier("1.3.36.8.2.1");

	/*
	 * ID for PersonalData
	 * <p>
	 * OID: 1.3.36.8.4.1
	 */
	public static readonly DerObjectIdentifier IdSigIONPersonalData = new DerObjectIdentifier("1.3.36.8.4.1");

	/*
	 * Certificate is conformant to german signature law.
	 * <p>
	 * OID: 1.3.36.8.1.1
	 */
	public static readonly DerObjectIdentifier IdSigICPSigConform = new DerObjectIdentifier("1.3.36.8.1.1");
}
