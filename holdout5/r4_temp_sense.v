module temp_sense (
  input             clk,
  input             rst_n,
  input             sample,
  input      [11:0] adc,
  output reg [11:0] temp
);
  reg [23:0] samples;

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      samples <= 24'd0;
      temp    <= 12'd0;
    end else if (sample) begin
      samples <= samples + 1'b1;
      if (samples > 24'd10_000_000)
        temp <= adc - 12'd40;
      else
        temp <= adc;
    end
  end
endmodule
