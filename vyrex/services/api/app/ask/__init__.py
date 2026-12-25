"""Ask VYREX: a question in plain English, an answer in which every fact is a cited row.

The design makes inventing a fact impossible rather than unlikely:

  lexicon.py   the words VYREX understands, mapped to a small set of concepts
  match.py     question -> one intent of a closed list, plus its slots; no model involved.
               Every word must be explained by the intent, or the question is refused
  intents.py   the closed list: what each intent needs and accepts, its read-only SQL, its
               sentence template, and which existing endpoint shows the same data (the
               caller's role is checked against THAT endpoint)
  service.py   one read-only transaction per question, with a time limit and row caps; a line
               without a citation raises instead of rendering
"""
