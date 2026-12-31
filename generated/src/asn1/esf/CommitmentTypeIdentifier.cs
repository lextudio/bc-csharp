namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;

public partial interface ICommitmentTypeIdentifier {
	public static readonly DerObjectIdentifier ProofOfOrigin = IPkcsObjectIdentifiers.IdCtiEtsProofOfOrigin;

	public static readonly DerObjectIdentifier ProofOfReceipt = IPkcsObjectIdentifiers.IdCtiEtsProofOfReceipt;

	public static readonly DerObjectIdentifier ProofOfDelivery = IPkcsObjectIdentifiers.IdCtiEtsProofOfDelivery;

	public static readonly DerObjectIdentifier ProofOfSender = IPkcsObjectIdentifiers.IdCtiEtsProofOfSender;

	public static readonly DerObjectIdentifier ProofOfApproval = IPkcsObjectIdentifiers.IdCtiEtsProofOfApproval;

	public static readonly DerObjectIdentifier ProofOfCreation = IPkcsObjectIdentifiers.IdCtiEtsProofOfCreation;
}
