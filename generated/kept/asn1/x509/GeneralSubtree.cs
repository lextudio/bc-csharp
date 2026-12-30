using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class GeneralSubtree
    {

        /// <summary>Return an <see cref="GeneralSubtree"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="GeneralSubtree"/>.</returns>
        public static GeneralSubtree GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new GeneralSubtree(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the minimum object.</summary>
        public DerInteger MinimumObject => minimum;

        /// <summary>Gets the maximum object.</summary>
        public DerInteger MaximumObject => maximum;
    }
}
