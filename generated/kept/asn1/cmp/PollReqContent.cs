using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class PollReqContent
    {

        /// <summary>Return an <see cref="PollReqContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PollReqContent"/>.</returns>
        public static PollReqContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PollReqContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PollReqContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PollReqContent"/>.</returns>
        public static PollReqContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PollReqContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
