//! Terminal questions (dialoguer); nothing is asked without a terminal.

use anyhow::{bail, Result};
use dialoguer::{Confirm, Input, Password, Select};
use std::io::IsTerminal;
use std::str::FromStr;

pub fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

fn need_tty(prompt: &str) -> Result<()> {
    if !interactive() {
        bail!("{prompt}: needed, but there is no terminal to ask (give it as an option)");
    }
    Ok(())
}

pub fn input(prompt: &str, default: Option<String>) -> Result<String> {
    need_tty(prompt)?;
    let mut i = Input::<String>::new().with_prompt(prompt);
    if let Some(d) = default {
        i = i.default(d);
    }
    Ok(i.interact_text()?.trim().to_string())
}

pub fn input_parse<T: FromStr>(prompt: &str, default: Option<String>) -> Result<T> {
    loop {
        let s = input(prompt, default.clone())?;
        match s.parse() {
            Ok(v) => return Ok(v),
            Err(_) => eprintln!("{s:?} is not valid"),
        }
    }
}

pub fn secret(prompt: &str) -> Result<String> {
    need_tty(prompt)?;
    Ok(Password::new().with_prompt(prompt).interact()?)
}

pub fn confirm(prompt: &str, default: bool) -> Result<bool> {
    need_tty(prompt)?;
    Ok(Confirm::new()
        .with_prompt(prompt)
        .default(default)
        .interact()?)
}

pub fn select(prompt: &str, items: &[String], default: usize) -> Result<usize> {
    need_tty(prompt)?;
    Ok(Select::new()
        .with_prompt(prompt)
        .items(items)
        .default(default)
        .interact()?)
}
