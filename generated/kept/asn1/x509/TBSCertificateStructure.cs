using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class TbsCertificateStructure
    {

        /// <summary>Return an <see cref="TbsCertificateStructure"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TbsCertificateStructure"/>.</returns>
        public static TbsCertificateStructure GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TbsCertificateStructure(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
