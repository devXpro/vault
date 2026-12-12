// The screen follows the language of the Paseo app that shows it (the SDK's translations); English otherwise.
import { defineTranslations } from "@getpaseo/plugin/client";
import { en } from "./en";
import { ru } from "./ru";
import { uk } from "./uk";

export const messages = defineTranslations({ resources: { en, ru, uk } });
