using System;

using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class RevDetails
    {

        /// <summary>Return an <see cref="RevDetails"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RevDetails"/>.</returns>
        public static RevDetails GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RevDetails(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="RevDetails"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RevDetails"/>.</returns>
        public static RevDetails GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RevDetails(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
