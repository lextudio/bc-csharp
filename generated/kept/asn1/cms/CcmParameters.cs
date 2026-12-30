using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class CcmParameters
    {

        /// <summary>Return an <see cref="CcmParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CcmParameters"/>.</returns>
        public static CcmParameters GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CcmParameters(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CcmParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CcmParameters"/>.</returns>
        public static CcmParameters GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CcmParameters(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
