# YARA under the hood

## Introduction

If you are reading this document you probably know already what is YARA and how to use it. If you don't, you can start by visiting [YARA's documentation page](http://yara.readthedocs.io/), where you can find more general information about YARA. This document is destined to YARA power users, developers who want to start contributing to the project, and curious people who want to dive into the inner details of how YARA works. However, for the sake of completeness, I'm going to provide a brief description of what YARA does.

YARA is a multi-purpose pattern matching tool, it accepts two inputs: a set of plain-text rules written in a custom language and a chunk of data to be scanned. The data could be a file, the memory space of a running process, or an arbitrary memory buffer if you are using `libyara`, the library implementing YARA's core features. In this document we are going to talk about "the data" when referring to the data being scanned. The output from YARA is the set of rules that are actually matching the provided data.

YARA rules are written in a very simple syntax that resembles the C programming language. This is how a YARA rule looks like:

```
rule pacman
{
  strings:
     $a = "blinky"
     $b = /pinky/
     $c = { 01 02 03 04 05 }
  condition:
     ($a or $b) and not $c
}
```

Each rule is usually composed of a set of patterns (also called strings) and a boolean condition determining how those patterns should relate to each other for the rule to match. In the example above the data should contain the text string "blinky" or match the regular expression /pinky/ but should not contain the byte sequence { 01 02 03 04 05 }. If the condition is met the rule matches and it's reported to the user.
