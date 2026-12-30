namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;

public partial interface INameConstraintValidator {
	void CheckPermitted(GeneralName name);

	void CheckExcluded(GeneralName name);

	void IntersectPermittedSubtree(GeneralSubtree permitted);

	void IntersectPermittedSubtree(GeneralSubtree[] permitted);

	void IntersectEmptyPermittedSubtree(int nameType);

	void AddExcludedSubtree(GeneralSubtree subtree);
}
